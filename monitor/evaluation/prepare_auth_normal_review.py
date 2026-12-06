"""Prepare a Human review packet for SSH/sudo Normal *candidates*.

No label is inferred. Previously reviewed training and held-out test events,
plus manifest time ranges, are excluded before selecting disjoint windows.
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
from events import dt, read_jsonl, windows, write_jsonl  # noqa: E402


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def event_digest(window: dict) -> str:
    ids = sorted(event["event_id"] for event in window["events"])
    return hashlib.sha256("\n".join(ids).encode()).hexdigest()


def frozen_auth_event_ids(frozen: Path) -> set[str]:
    report = json.loads((frozen / "freeze.json").read_text(encoding="utf-8"))
    if report.get("status") != "independent_human_auth_review_frozen":
        raise ValueError("Expected a frozen Human auth review to exclude")
    for name, expected in report["sha256"].items():
        if digest(frozen / name) != expected:
            raise ValueError("Previously reviewed auth packet checksum mismatch: " + name)
    previous = read_jsonl(frozen / "windows.jsonl")
    return {event["event_id"] for window in previous for event in window["events"]}


def choose(all_windows: list[dict], training_ids: set[str],
           heldout_event_ids: set[str], intervals: list[tuple],
           guard_seconds: int = 60) -> tuple[list[dict], dict]:
    by_id = {window["window_id"]: window for window in all_windows}
    if not training_ids <= by_id.keys():
        raise ValueError("Reviewed training windows cannot be reconstructed")
    training_events = {event["event_id"] for window_id in training_ids
                       for event in by_id[window_id]["events"]}
    excluded_events = training_events | heldout_event_ids
    guarded = [(start - timedelta(seconds=guard_seconds),
                end + timedelta(seconds=guard_seconds)) for start, end in intervals]
    counts: Counter[str] = Counter()
    eligible = []
    for window in all_windows:
        if not any(event["source_type"] in ("ssh", "sudo")
                   for event in window["events"]):
            continue
        counts["auth_signal_windows"] += 1
        if any(event["event_id"] in excluded_events for event in window["events"]):
            counts["reused_training_or_test_event"] += 1
            continue
        begin, end = dt(window["window_start"]), dt(window["window_end"])
        if any(begin < stop and start < end for start, stop in guarded):
            counts["manifest_guard_overlap"] += 1
            continue
        eligible.append(window)
    selected = []
    last_end: dict[str, str] = {}
    for window in sorted(eligible, key=lambda row: (row["window_start"], row["host"])):
        if window["window_start"] < last_end.get(window["host"], ""):
            counts["overlapping_candidate"] += 1
            continue
        selected.append(window)
        last_end[window["host"]] = window["window_end"]
    counts["selected_for_human_review"] = len(selected)
    return selected, dict(counts)


def prepare(source: Path, training_csv: Path, training_freeze: Path,
            heldout_windows: Path, heldout_freeze: Path,
            manifests_dir: Path, output: Path,
            exclude_frozen: Path | None = None) -> dict:
    training_hash = json.loads(training_freeze.read_text(encoding="utf-8"))[
        "source_sha256"]["candidates_csv"]
    test_hash = json.loads(heldout_freeze.read_text(encoding="utf-8"))[
        "sha256"]["windows.jsonl"]
    if digest(training_csv) != training_hash or digest(heldout_windows) != test_hash:
        raise ValueError("Frozen training or held-out test source checksum mismatch")
    with training_csv.open(encoding="utf-8-sig", newline="") as stream:
        training_ids = {row["window_id"] for row in csv.DictReader(stream)}
    if len(training_ids) != 5000:
        raise ValueError("Expected exactly 5,000 reviewed training IDs")
    heldout = read_jsonl(heldout_windows)
    if not heldout:
        raise ValueError("Held-out test is empty")
    heldout_events = {event["event_id"] for window in heldout
                      for event in window["events"]}
    if exclude_frozen is not None:
        heldout_events.update(frozen_auth_event_ids(exclude_frozen))
    intervals = []
    for path in manifests_dir.rglob("*.json"):
        item = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(item, dict) and item.get("start_time_utc") and item.get("end_time_utc"):
            intervals.append((dt(item["start_time_utc"]), dt(item["end_time_utc"])))
    with sqlite3.connect("file:" + str(source) + "?mode=ro", uri=True) as db:
        db.execute("BEGIN")
        source_events = [json.loads(row[0]) for row in
                         db.execute("SELECT json FROM events ORDER BY time,id")]
    selected, counts = choose(windows(source_events), training_ids, heldout_events, intervals)
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    write_jsonl(output / "windows.jsonl", selected)
    fields = ("window_id", "window_start_utc", "window_end_utc", "host",
              "event_count", "event_ids_sha256", "ssh_events", "sudo_events",
              "failed_auth", "successful_auth", "human_label",
              "reviewer", "human_reason")
    with (output / "review_template.csv").open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for window in selected:
            window_events = window["events"]
            writer.writerow({
                "window_id": window["window_id"],
                "window_start_utc": window["window_start"],
                "window_end_utc": window["window_end"],
                "host": window["host"],
                "event_count": window["event_count"],
                "event_ids_sha256": event_digest(window),
                "ssh_events": sum(e["source_type"] == "ssh" for e in window_events),
                "sudo_events": sum(e["source_type"] == "sudo" for e in window_events),
                "failed_auth": sum(e["outcome"] == "failure" and
                                   e["source_type"] in ("ssh", "sudo") for e in window_events),
                "successful_auth": sum(e["outcome"] == "success" and
                                       e["source_type"] in ("ssh", "sudo") for e in window_events),
                "human_label": "", "reviewer": "", "human_reason": "",
            })
    report = {
        "status": "candidate_only_pending_independent_human_review",
        "selection": "SSH or sudo source log, disjoint from reviewed training, held-out test and prior auth review events,"
                     " at least 60 seconds from known manifest intervals, nonoverlapping per host",
        "excluded_prior_auth_review_sha256": digest(exclude_frozen / "freeze.json")
            if exclude_frozen is not None else None,
        "counts": counts,
        "manifest_intervals_checked": len(intervals),
        "source_event_rows": len(source_events),
        "source_sha256": {name: digest(output / name)
                          for name in ("windows.jsonl", "review_template.csv")},
        "limitations": [
            "A source-type filter cannot establish Normal ground truth.",
            "Known manifests may not cover every historical attack or maintenance action.",
            "An independent Human must inspect source logs and fill every label and reason.",
            "This packet does not train, tune, or activate a model.",
        ],
    }
    (output / "packet_manifest.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for path in output.iterdir():
        path.chmod(0o600)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    packet = RUNTIME / "review_packets/normal_candidate_20261206"
    parser.add_argument("--source", type=Path, default=RUNTIME / "live/events.sqlite")
    parser.add_argument("--training-csv", type=Path,
                        default=packet / "normal_candidates.csv")
    parser.add_argument("--training-freeze", type=Path,
                        default=packet / "human_freeze_20261207/review_freeze.json")
    parser.add_argument("--heldout-windows", type=Path,
                        default=RUNTIME / "review_packets/final_test_20261207_A_44/windows.jsonl")
    parser.add_argument("--heldout-freeze", type=Path,
                        default=RUNTIME / "review_packets/final_test_20261207_A_44/freeze.json")
    parser.add_argument("--manifests-dir", type=Path, default=RUNTIME / "manifests")
    parser.add_argument("--exclude-frozen", type=Path,
                        help="Previously frozen Human auth review whose events must be excluded")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(prepare(args.source, args.training_csv, args.training_freeze,
                             args.heldout_windows, args.heldout_freeze,
                             args.manifests_dir, args.output,
                             args.exclude_frozen), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
