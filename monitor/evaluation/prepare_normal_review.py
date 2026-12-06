"""Prepare a read-only Normal *candidate* packet from live service windows.

No source log, model score, ground-truth label, or Human review is changed.
Candidates require independent evidence review before use as Normal training
data. Run on Monitoring Server from evaluation with --output under review_packets.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sqlite3
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "runtime"
sys.path.insert(0, str(ROOT))
from events import dt, read_jsonl, windows  # noqa: E402

EXACT_MESSAGES = {
    "Starting tlcn-queue-watch.service - TLCN rsyslog queue observer...",
    "tlcn-queue-watch.service: Deactivated successfully.",
    "Finished tlcn-queue-watch.service - TLCN rsyslog queue observer.",
    "Starting sysstat-collect.service - system activity accounting tool...",
    "sysstat-collect.service: Deactivated successfully.",
    "Finished sysstat-collect.service - system activity accounting tool.",
}
CPU_MESSAGE = re.compile(r"tlcn-queue-watch\.service: Consumed [0-9]+(?:\.[0-9]+)?s CPU time\.")
SERVICE_NAMES = {"tlcn-queue-watch.service", "sysstat-collect.service"}


def expected_routine_event(event: dict) -> bool:
    message = event.get("message")
    return (event.get("source_type") == "service"
            and event.get("service") in SERVICE_NAMES
            and event.get("outcome") != "failure"
            and isinstance(message, str)
            and (message in EXACT_MESSAGES or bool(CPU_MESSAGE.fullmatch(message))))


def read_live(source: Path) -> tuple[list[dict], dict[str, dict]]:
    with sqlite3.connect("file:" + str(source) + "?mode=ro", uri=True) as db:
        db.execute("BEGIN")
        events = [json.loads(row[0]) for row in db.execute("SELECT json FROM events ORDER BY time,id")]
        scores = {row[0]: json.loads(row[1]) for row in db.execute("SELECT id,json FROM scored")}
    return events, scores


def prepare(source: Path, manifest: Path, output: Path, limit: int) -> dict:
    if limit < 1:
        raise ValueError("Limit must be positive")
    events, scores = read_live(source)
    campaigns = read_jsonl(manifest)
    if not campaigns:
        raise ValueError("Pilot manifest is empty")
    last_pilot = max(dt(item["end_time_utc"]).timestamp() for item in campaigns)
    cutoff = last_pilot + 86400
    counts: Counter[str] = Counter()
    eligible = []
    for window in windows(events):
        if dt(window["window_start"]).timestamp() < cutoff:
            counts["before_pilot_cooldown"] += 1
            continue
        scored = scores.get(window["window_id"])
        if scored is None:
            counts["not_scored"] += 1
            continue
        if (scored.get("host") != window["host"]
                or scored.get("window_start") != window["window_start"]
                or scored.get("window_end") != window["window_end"]
                or int(scored.get("event_count") or 0) != window["event_count"]):
            counts["source_score_mismatch"] += 1
            continue
        if not all(expected_routine_event(event) for event in window["events"]):
            counts["outside_routine_allowlist"] += 1
            continue
        flags = (int(bool(scored.get("hard_voting"))), int(bool(scored.get("soft_voting"))))
        eligible.append({
            "window_id": window["window_id"],
            "window_start_utc": window["window_start"],
            "window_end_utc": window["window_end"],
            "host": window["host"],
            "event_count": window["event_count"],
            "hard_voting": flags[0],
            "soft_voting": flags[1],
            "services": ";".join(sorted({event["service"] for event in window["events"]})),
            "event_ids_sha256": hashlib.sha256("\n".join(sorted(event["event_id"] for event in window["events"]))
                                              .encode()).hexdigest(),
        })
    eligible.sort(key=lambda row: (row["window_start_utc"], row["host"], row["window_id"]))
    selected = eligible[:limit]
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    fields = ("window_id", "window_start_utc", "window_end_utc", "host", "event_count",
              "hard_voting", "soft_voting", "services", "event_ids_sha256")
    candidates = output / "normal_candidates.csv"
    with candidates.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(selected)
    # Deliberately blank: this packet is not a Human review or ground truth.
    template = output / "review_template.csv"
    with template.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(("window_id", "reviewer", "reviewed_label", "reason", "reviewed_at_utc"))
        for row in selected:
            writer.writerow((row["window_id"], "", "", "", ""))
    samples = output / "sample_window_ids.csv"
    with samples.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        if selected:
            sample_indices = sorted({round(i * (len(selected) - 1) / 19) for i in range(20)})
            writer.writerows(selected[index] for index in sample_indices)
    summary = {
        "status": "candidate_only_not_human_reviewed",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_event_rows": len(events),
        "scored_rows": len(scores),
        "last_pilot_end_utc": datetime.fromtimestamp(last_pilot, timezone.utc).isoformat(),
        "cooldown_hours": 24,
        "eligible_windows": len(eligible),
        "selected_windows": len(selected),
        "selected_flagged_by_model": sum(bool(row["hard_voting"] or row["soft_voting"]) for row in selected),
        "selected_by_day": dict(sorted(Counter(row["window_start_utc"][:10] for row in selected).items())),
        "excluded": dict(counts),
        "allowed_services": sorted(SERVICE_NAMES),
        "allowed_exact_messages": sorted(EXACT_MESSAGES),
        "allowed_cpu_pattern": CPU_MESSAGE.pattern,
        "candidate_csv_sha256": hashlib.sha256(candidates.read_bytes()).hexdigest(),
        "review_template_completed_rows": 0,
        "limitation": "Model flags are retained as review context. A matching service template is not proof of Normal behavior. Sliding windows overlap. Independent review and a purged train/test split are still required.",
    }
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
                                         encoding="utf-8")
    for path in output.iterdir():
        path.chmod(0o600)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT / "live/events.sqlite")
    parser.add_argument("--manifest", type=Path,
                        default=ROOT / "results/PILOT_20261025_FINAL/manifest.jsonl")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--limit", type=int, default=5000)
    args = parser.parse_args()
    print(json.dumps(prepare(args.source, args.manifest, args.output, args.limit),
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
