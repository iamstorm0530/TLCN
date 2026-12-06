"""Audit a Normal candidate packet without altering logs, labels, or scores.

This is an AI-assisted technical assessment, not a Human review or ground truth.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sqlite3
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "runtime"
sys.path.insert(0, str(ROOT))
from events import dt, windows  # noqa: E402
from prepare_normal_review import expected_routine_event  # noqa: E402


def audit(packet: Path, source: Path, manifests_dir: Path) -> dict:
    candidates_path = packet / "normal_candidates.csv"
    summary = json.loads((packet / "summary.json").read_text(encoding="utf-8"))
    with candidates_path.open(encoding="utf-8", newline="") as stream:
        candidates = list(csv.DictReader(stream))
    if len(candidates) != summary["selected_windows"]:
        raise ValueError("Candidate count differs from packet summary")
    digest = hashlib.sha256(candidates_path.read_bytes()).hexdigest()
    if digest != summary["candidate_csv_sha256"]:
        raise ValueError("Candidate CSV digest differs from packet summary")
    if len({r["window_id"] for r in candidates}) != len(candidates):
        raise ValueError("Duplicate window IDs in candidate CSV")

    with sqlite3.connect("file:" + str(source) + "?mode=ro", uri=True) as db:
        db.execute("BEGIN")
        events = [json.loads(row[0]) for row in db.execute("SELECT json FROM events ORDER BY time,id")]
        scores = {row[0]: json.loads(row[1]) for row in db.execute("SELECT id,json FROM scored")}
    selected = {r["window_id"]: r for r in candidates}
    reconstructed = {w["window_id"]: w for w in windows(events) if w["window_id"] in selected}

    manifests = []
    for path in manifests_dir.rglob("*.json"):
        item = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(item, dict) and "start_time_utc" in item and "end_time_utc" in item:
            manifests.append((dt(item["start_time_utc"]), dt(item["end_time_utc"])))

    failures: Counter[str] = Counter()
    event_types: Counter[str] = Counter()
    flags: Counter[str] = Counter()
    services: Counter[str] = Counter()
    distinct_ids: set[str] = set()
    assessed = []
    for row in candidates:
        issues = []
        w = reconstructed.get(row["window_id"])
        score = scores.get(row["window_id"])
        if w is None:
            issues.append("missing_reconstructed_window")
        if score is None:
            issues.append("missing_score")
        if w is not None:
            expected_fields = {
                "window_start_utc": w["window_start"],
                "window_end_utc": w["window_end"],
                "host": w["host"],
                "event_count": str(w["event_count"]),
                "services": ";".join(sorted({e.get("service") or "" for e in w["events"]})),
                "event_ids_sha256": hashlib.sha256("\n".join(sorted(e["event_id"] for e in w["events"])).encode()).hexdigest(),
            }
            for key, value in expected_fields.items():
                if row[key] != value:
                    issues.append("source_mismatch:" + key)
            start, end = dt(w["window_start"]), dt(w["window_end"])
            if any(start < stop and begin < end for begin, stop in manifests):
                issues.append("manifest_overlap")
            for event in w["events"]:
                distinct_ids.add(event["event_id"])
                event_types[event.get("message", "")] += 1
                services[event.get("service", "")] += 1
                if not expected_routine_event(event):
                    issues.append("outside_allowlist")
                if event.get("process") != "systemd":
                    issues.append("unexpected_process")
                if event.get("user") or event.get("src_ip"):
                    issues.append("user_or_ip_present")
                if event.get("message", "") not in event.get("raw_message", ""):
                    issues.append("message_raw_mismatch")
                if event.get("host") != w["host"] or not start <= dt(event["event_time"]) < end:
                    issues.append("event_outside_window")
        if score is not None:
            if w is not None and any((score.get(k) != w[k] for k in
                                      ("host", "window_start", "window_end", "event_count"))):
                issues.append("score_source_mismatch")
            for key in ("hard_voting", "soft_voting"):
                if row[key] != str(int(bool(score.get(key)))):
                    issues.append("score_flag_mismatch:" + key)
            flags[row["hard_voting"] + row["soft_voting"]] += 1
        verdict = "routine_pattern_verified" if not issues else "requires_investigation"
        for issue in set(issues):
            failures[issue] += 1
        assessed.append({"window_id": row["window_id"], "reviewer_type": "AI_assisted",
                         "assessment": verdict, "issues": ";".join(sorted(set(issues)))})

    if len(assessed) != 5000:
        failures["not_5000_candidates"] += 1
    now = datetime.now(timezone.utc).isoformat()
    report = {
        "assessed_at_utc": now,
        "assessor": "Codex AI, authorized by user; not an independent Human reviewer",
        "status": "AI_assisted_technical_assessment_only",
        "candidate_count": len(candidates),
        "routine_pattern_verified": sum(r["assessment"] == "routine_pattern_verified" for r in assessed),
        "requires_investigation": sum(r["assessment"] == "requires_investigation" for r in assessed),
        "failure_counts": dict(sorted(failures.items())),
        "distinct_source_events": len(distinct_ids),
        "event_memberships_by_service": dict(sorted(services.items())),
        "event_memberships_by_message": dict(sorted(event_types.items())),
        "model_flags": dict(sorted(flags.items())),
        "manifests_checked": len(manifests),
        "candidate_csv_sha256": digest,
        "limitations": [
            "Routine templates and scheduled services do not establish independent Human ground truth.",
            "Overlapping windows reuse source events and are not independent examples.",
            "The selection covers only two service patterns; it does not represent all Normal SSH or sudo activity.",
            "The current timer configuration was inspected separately; historical service configuration was not independently proven.",
        ],
    }
    out_csv = packet / "codex_assessment.csv"
    out_json = packet / "codex_assessment.json"
    if out_csv.exists() or out_json.exists():
        raise FileExistsError("Assessment files already exist; preserve the earlier audit")
    with out_csv.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=("window_id", "reviewer_type", "assessment", "issues"))
        writer.writeheader()
        writer.writerows(assessed)
    out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    out_csv.chmod(0o600)
    out_json.chmod(0o600)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet", type=Path, required=True)
    parser.add_argument("--source", type=Path, default=ROOT / "live/events.sqlite")
    parser.add_argument("--manifests-dir", type=Path, default=ROOT / "manifests")
    args = parser.parse_args()
    print(json.dumps(audit(args.packet, args.source, args.manifests_dir), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
