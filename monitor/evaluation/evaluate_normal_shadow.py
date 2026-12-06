"""Score a Normal shadow model only on later, independently reviewed test windows.

The test freeze must contain SHA-256 hashes for windows.jsonl and labels.jsonl.
Pilot candidate labels are deliberately rejected. This never activates a model.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import joblib

RUNTIME = Path(__file__).resolve().parents[1] / "runtime"
sys.path.insert(0, str(RUNTIME))
from events import dt, read_jsonl, write_jsonl  # noqa: E402
from models import metrics, predict  # noqa: E402
from train_normal_shadow import validated_windows  # noqa: E402


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def evaluate(args: argparse.Namespace) -> dict:
    summary = json.loads(args.candidate_summary.read_text(encoding="utf-8"))
    if summary["status"] != "shadow_candidate_not_active_pending_later_attack_test":
        raise ValueError("Expected an inactive Normal shadow candidate")
    if sha256(args.model) != summary["candidate_model_sha256"]:
        raise ValueError("Candidate model differs from its training summary")
    reviewed, _ = validated_windows(args.source, args.candidates, args.reviews,
                                    args.review_freeze)
    if sha256(args.reviews) != summary["input_sha256"]["human_review_csv"]:
        raise ValueError("Training review differs from candidate summary")

    frozen = json.loads(args.test_freeze.read_text(encoding="utf-8"))
    for path in (args.windows, args.labels):
        if sha256(path) != frozen["sha256"][path.name]:
            raise ValueError("Held-out evidence checksum mismatch: " + path.name)
    windows = read_jsonl(args.windows)
    labels = read_jsonl(args.labels)
    ids = [window["window_id"] for window in windows]
    by_id = {label["window_id"]: label for label in labels}
    if not windows or len(ids) != len(set(ids)) or len(labels) != len(by_id):
        raise ValueError("Empty or duplicate held-out windows/labels")
    if set(ids) != set(by_id):
        raise ValueError("Held-out window and label IDs differ")
    if any(label.get("review_status") != "reviewed_by_independent_member"
           or label.get("label") not in (0, 1)
           or not str(label.get("reviewer", "")).strip()
           or not str(label.get("reason", "")).strip()
           for label in labels):
        raise ValueError("Independent Human labels and reasons are required")
    if {label["label"] for label in labels} != {0, 1}:
        raise ValueError("Held-out test must contain both Normal and anomaly")

    reviewed_end = max(dt(window["window_end"]) for window in reviewed)
    if min(dt(window["window_start"]) for window in windows) < reviewed_end:
        raise ValueError("Held-out test overlaps the reviewed Normal population")
    reviewed_event_ids = {event["event_id"] for window in reviewed
                          for event in window["events"]}
    test_event_ids = {event["event_id"] for window in windows
                      for event in window["events"]}
    if reviewed_event_ids & test_event_ids:
        raise ValueError("Held-out test reuses training-population events")

    model = joblib.load(args.model)
    if model.get("status") != summary["status"]:
        raise ValueError("Candidate status differs from summary")
    predictions = predict(model, windows)
    y = [by_id[window_id]["label"] for window_id in ids]
    methods = ("iforest", "knn", "ocsvm", "hard_voting", "soft_voting")
    results = {}
    for name in methods:
        predicted = [row["votes"][name] if name in row["votes"] else row[name]
                     for row in predictions]
        score = None if name == "hard_voting" else [
            row["scores"][name] if name in row["scores"] else row["soft_score"]
            for row in predictions]
        results[name] = metrics(y, predicted, score)
    output = {
        "status": "held_out_window_level_evaluation_not_model_activation",
        "test_windows": len(windows),
        "test_event_ids": len(test_event_ids),
        "test_normal_windows": y.count(0),
        "test_anomaly_windows": y.count(1),
        "metrics": results,
        "sha256": {"candidate_model": sha256(args.model),
                   "test_windows": sha256(args.windows),
                   "test_labels": sha256(args.labels),
                   "test_freeze": sha256(args.test_freeze)},
        "limitations": [
            "Sliding test windows may share events; window counts are not independent runs.",
            "Scenario-level coverage and source logs must be reported separately.",
            "This script does not activate or replace the running detector.",
        ],
    }
    args.output.mkdir(parents=True, exist_ok=False, mode=0o700)
    (args.output / "metrics.json").write_text(
        json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write_jsonl(args.output / "predictions.jsonl", predictions)
    for path in args.output.iterdir():
        path.chmod(0o600)
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    packet = RUNTIME / "review_packets/normal_candidate_20261206"
    parser.add_argument("--source", type=Path, default=RUNTIME / "live/events.sqlite")
    parser.add_argument("--candidates", type=Path, default=packet / "normal_candidates.csv")
    parser.add_argument("--reviews", type=Path, default=packet / "human_freeze_20261207/human_normal_5000.csv")
    parser.add_argument("--review-freeze", type=Path, default=packet / "human_freeze_20261207/review_freeze.json")
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--candidate-summary", type=Path, required=True)
    parser.add_argument("--windows", type=Path, required=True)
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--test-freeze", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    print(json.dumps(evaluate(parser.parse_args()), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
