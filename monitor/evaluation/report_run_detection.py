"""Measure run-level offline detection from the locked campaign's source events.

This does not change the model, Human labels, source packet, or alert delivery.
One flagged 60-second window may contain evidence from multiple scripted runs.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

import joblib

from lock_candidate import verify

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runtime"))
from events import matches, read_jsonl  # noqa: E402
from models import predict  # noqa: E402


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def measure(candidate: Path, packet: Path, frozen: Path, metrics_file: Path) -> tuple[list[dict], dict]:
    lock = verify(candidate, ROOT)
    packet_receipt = json.loads((packet / "packet_manifest.json").read_text(encoding="utf-8"))
    for name, digest in packet_receipt["source_sha256"].items():
        if sha256(packet / name) != digest:
            raise ValueError("Campaign source checksum changed: " + name)
    review_receipt = json.loads((frozen / "freeze.json").read_text(encoding="utf-8"))
    if review_receipt["status"] != "independent_human_review_frozen":
        raise ValueError("Human review is not frozen")
    for name, digest in review_receipt["sha256"].items():
        if sha256(frozen / name) != digest:
            raise ValueError("Human review checksum changed: " + name)
    if (review_receipt["packet_manifest_sha256"] != sha256(packet / "packet_manifest.json")
            or sha256(frozen / "windows.jsonl") != sha256(packet / "windows.jsonl")):
        raise ValueError("Frozen Human review differs from source campaign")
    report = json.loads(metrics_file.read_text(encoding="utf-8"))
    if (report["model_lock_sha256"] != sha256(candidate / "model_lock.json")
            or report["human_freeze_sha256"] != sha256(frozen / "freeze.json")
            or report["reports"]["focused_candidate"]["model_sha256"] != lock["candidate_sha256"]):
        raise ValueError("Locked evaluation and model differ")

    runs = read_jsonl(packet / "manifest.jsonl")
    coverage = read_jsonl(packet / "coverage.jsonl")
    windows = read_jsonl(packet / "windows.jsonl")
    candidates = read_jsonl(packet / "candidate_labels.jsonl")
    labels = read_jsonl(frozen / "labels.jsonl")
    if (len(runs) != 50 or len(coverage) != 50 or len(windows) != 23
            or len(labels) != 23 or len(candidates) != 23):
        raise ValueError("Unexpected campaign or window counts")
    ids = [run["attack_id"] for run in runs]
    if len(set(ids)) != 50 or Counter(run["scenario"] for run in runs) != {
            scenario: 10 for scenario in ("S1", "S2", "S3", "S4", "S5")}:
        raise ValueError("Expected 10 unique runs per scenario")
    by_coverage = {row["attack_id"]: row for row in coverage}
    if len(by_coverage) != 50 or any(
            not by_coverage[run_id]["execution_pass"]
            or by_coverage[run_id]["matching_events"] <= 0 for run_id in ids):
        raise ValueError("Not all runs have source-log evidence")
    if ([window["window_id"] for window in windows] !=
            [label["window_id"] for label in labels] or
            [window["window_id"] for window in windows] !=
            [row["window_id"] for row in candidates]):
        raise ValueError("Window and Human label order differs")
    predicted = predict(joblib.load(candidate / "models.joblib"), windows)
    if [window["window_id"] for window in windows] != [row["window_id"] for row in predicted]:
        raise ValueError("Prediction window IDs differ")
    confusion = Counter((int(label["label"]), int(row["hard_voting"]))
                        for label, row in zip(labels, predicted))
    locked = report["reports"]["focused_candidate"]["metrics"]["hard_voting"]
    if (confusion[(1, 1)], confusion[(0, 0)], confusion[(0, 1)], confusion[(1, 0)]) != (
            locked["tp"], locked["tn"], locked["fp"], locked["fn"]):
        raise ValueError("Predictions do not reproduce the locked test metrics")

    by_run: dict[str, list[tuple[int, set[str]]]] = {run_id: [] for run_id in ids}
    for index, (window, candidate_row) in enumerate(zip(windows, candidates)):
        matched = {}
        for run in runs:
            event_ids = {event["event_id"] for event in window["events"] if matches(event, run)}
            if event_ids:
                matched[run["attack_id"]] = event_ids
                by_run[run["attack_id"]].append((index, event_ids))
        if set(matched) != set(candidate_row["attack_ids"]):
            raise ValueError("Candidate run association differs from source events")

    rows = []
    for run in sorted(runs, key=lambda item: (item["scenario"], item["attack_id"])):
        linked = by_run[run["attack_id"]]
        unique_events = set().union(*(event_ids for _, event_ids in linked)) if linked else set()
        flagged = sum(int(predicted[index]["hard_voting"]) == 1 and
                      int(labels[index]["label"]) == 1 for index, _ in linked)
        rows.append({"attack_id": run["attack_id"], "scenario": run["scenario"],
                     "run_start_utc": run["start_time_utc"],
                     "run_end_utc": run["end_time_utc"],
                     "source_matching_events": by_coverage[run["attack_id"]]["matching_events"],
                     "matching_event_ids_in_selected_windows": len(unique_events),
                     "selected_windows_with_matching_events": len(linked),
                     "flagged_human_anomaly_windows": flagged,
                     "detected_offline": int(flagged > 0)})
    scenarios = []
    for scenario in ("S1", "S2", "S3", "S4", "S5"):
        group = [row for row in rows if row["scenario"] == scenario]
        detected = sum(row["detected_offline"] for row in group)
        scenarios.append({"scenario": scenario, "runs_with_source_log": len(group),
                          "runs_with_selected_window": sum(row["selected_windows_with_matching_events"] > 0 for row in group),
                          "detected_offline": detected,
                          "undetected_or_not_selected": len(group) - detected,
                          "detection_fraction": detected / len(group)})
    summary = {"phase": "locked_offline_run_association_not_live_alert_delivery",
               "campaign": packet_receipt["campaign"],
               "model_sha256": lock["candidate_sha256"],
               "model_lock_sha256": sha256(candidate / "model_lock.json"),
               "human_freeze_sha256": sha256(frozen / "freeze.json"),
               "packet_manifest_sha256": sha256(packet / "packet_manifest.json"),
               "source_runs_with_log": len(rows),
               "selected_windows": len(windows),
               "detected_runs": sum(row["detected_offline"] for row in rows),
               "scenarios": scenarios,
               "limitations": [
                   "Detection is an offline locked-model score, not proof of live notifier delivery or latency.",
                   "Runs sharing a sliding window are correlated; 50 runs are not 50 independent test windows.",
                   "A run without a selected window is counted as not detected, even if its log exists in source SQLite.",
               ]}
    return rows, summary


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--candidate", type=Path, required=True)
    p.add_argument("--packet", type=Path, required=True)
    p.add_argument("--frozen", type=Path, required=True)
    p.add_argument("--metrics", type=Path, required=True)
    p.add_argument("--output-csv", type=Path, required=True)
    p.add_argument("--output-json", type=Path, required=True)
    args = p.parse_args()
    rows, summary = measure(args.candidate, args.packet, args.frozen, args.metrics)
    for path in (args.output_csv, args.output_json):
        if path.exists():
            raise FileExistsError(path)
        path.parent.mkdir(parents=True, exist_ok=True)
    with args.output_csv.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    summary["run_csv_sha256"] = sha256(args.output_csv)
    with args.output_json.open("x", encoding="utf-8") as stream:
        json.dump(summary, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
