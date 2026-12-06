"""Prepare an S1–S5 evidence packet from live SQLite without approving labels.

This reads the detector's event store and the two VM execution manifests. It
never changes the active model, source events, scores, or Human review records.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sqlite3
import sys
from collections import Counter
from datetime import timedelta
from pathlib import Path

RUNTIME = Path(__file__).resolve().parents[1] / "runtime"
sys.path.insert(0, str(RUNTIME))
from events import dt, iso, labels, matches, windows, write_jsonl  # noqa: E402


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(args: argparse.Namespace) -> dict:
    runs = []
    for location in (args.attacker_manifest, args.server_manifest):
        runs.extend(json.loads(path.read_text(encoding="utf-8"))
                    for path in sorted(location.glob("*.json")))
    counts = Counter(run["scenario"] for run in runs)
    if counts != {name: args.repeats for name in ("S1", "S2", "S3", "S4", "S5")}:
        raise ValueError("Expected the requested number of runs for every scenario")
    if (len({run["attack_id"] for run in runs}) != len(runs)
            or any(not run["execution_pass"] or run["campaign"] != args.campaign
                   for run in runs)):
        raise ValueError("Campaign manifests are incomplete or inconsistent")
    first = min(dt(run["start_time_utc"]) for run in runs)
    last = max(dt(run["end_time_utc"]) for run in runs)
    capture_start = first - timedelta(minutes=args.before_minutes)
    capture_end = last + timedelta(minutes=args.after_minutes)

    with sqlite3.connect("file:" + str(args.source) + "?mode=ro", uri=True) as db:
        db.execute("BEGIN")
        rows = db.execute("SELECT json FROM events WHERE time >= ? AND time < ? ORDER BY time,id",
                          ((capture_start - timedelta(seconds=60)).timestamp(),
                           capture_end.timestamp()))
        events = [json.loads(row[0]) for row in rows]
    selected = [window for window in windows(events)
                if dt(window["window_start"]) >= capture_start
                and dt(window["window_end"]) <= capture_end]
    if not selected:
        raise ValueError("No event windows were captured")
    coverage = [{"attack_id": run["attack_id"], "scenario": run["scenario"],
                 "matching_events": sum(matches(event, run) for event in events),
                 "execution_pass": run["execution_pass"]} for run in runs]
    if any(row["matching_events"] == 0 for row in coverage):
        missing = [row["attack_id"] for row in coverage if row["matching_events"] == 0]
        raise ValueError("No source log evidence for: " + ", ".join(missing))
    proposed = labels(selected, runs)
    output = args.output
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    write_jsonl(output / "manifest.jsonl", runs)
    write_jsonl(output / "windows.jsonl", selected)
    write_jsonl(output / "candidate_labels.jsonl", proposed)
    write_jsonl(output / "coverage.jsonl", coverage)
    with (output / "review_template.csv").open("x", encoding="utf-8", newline="") as stream:
        fields = ("window_id", "host", "window_start_utc", "window_end_utc",
                  "event_count", "candidate_label", "candidate_scenarios",
                  "reviewer", "reviewed_label", "reason", "review_status")
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for window, candidate in zip(selected, proposed):
            writer.writerow({"window_id": window["window_id"], "host": window["host"],
                             "window_start_utc": window["window_start"],
                             "window_end_utc": window["window_end"],
                             "event_count": window["event_count"],
                             "candidate_label": candidate["label"],
                             "candidate_scenarios": ";".join(candidate["scenarios"])})
    source_hashes = {path.name: sha256(path) for path in output.iterdir() if path.is_file()}
    summary = {"status": "candidate_only_pending_independent_human_review",
               "campaign": args.campaign, "manifest_runs": len(runs),
               "scenario_runs": dict(sorted(counts.items())),
               "capture_start_utc": iso(capture_start), "capture_end_utc": iso(capture_end),
               "stored_events_in_interval": len(events), "candidate_windows": len(selected),
               "candidate_label_counts": dict(Counter(str(row["label"]) for row in proposed)),
               "all_runs_have_matching_log": True, "source_sha256": source_hashes,
               "limitations": [
                   "Execution manifests and matching timestamps are review evidence, not ground truth.",
                   "The review template deliberately contains no approved Human labels.",
                   "Sliding windows can share events and do not equal independent executions.",
               ]}
    (output / "packet_manifest.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for path in output.iterdir():
        path.chmod(0o600)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign", required=True)
    parser.add_argument("--repeats", type=int, default=10)
    parser.add_argument("--source", type=Path, default=RUNTIME / "live/events.sqlite")
    parser.add_argument("--attacker-manifest", type=Path, required=True)
    parser.add_argument("--server-manifest", type=Path, required=True)
    parser.add_argument("--before-minutes", type=int, default=10)
    parser.add_argument("--after-minutes", type=int, default=5)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.repeats < 1 or args.before_minutes < 0 or args.after_minutes < 0:
        parser.error("Invalid count or capture interval")
    print(json.dumps(prepare(args), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
