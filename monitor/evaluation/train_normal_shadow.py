"""Train a separate anomaly-model candidate from frozen Human Normal reviews.

The active detector model, original events, and Human labels are never changed.
Normal-only diagnostic rates are not attack-detection or final-test metrics.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sqlite3
import sys
import warnings
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

RUNTIME = Path(__file__).resolve().parents[1] / "runtime"
sys.path.insert(0, str(RUNTIME))
from events import windows  # noqa: E402
from models import baseline_of, matrix, ranks, scores  # noqa: E402


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_csv(path: Path) -> list[dict]:
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def validated_windows(source: Path, candidates_path: Path, reviews_path: Path,
                      freeze_path: Path) -> tuple[list[dict], dict]:
    freeze = json.loads(freeze_path.read_text(encoding="utf-8"))
    hashes = freeze["source_sha256"]
    if sha256(candidates_path) != hashes["candidates_csv"]:
        raise ValueError("Candidate CSV differs from frozen source")
    if sha256(reviews_path) != hashes["frozen_review_csv"]:
        raise ValueError("Human review CSV differs from frozen source")
    candidates = read_csv(candidates_path)
    reviews = read_csv(reviews_path)
    ids = [row["window_id"] for row in candidates]
    reviewed = [row["window_id"] for row in reviews]
    if len(ids) != len(reviewed) or len(ids) != 5000 or len(set(ids)) != 5000:
        raise ValueError("Expected 5,000 unique candidate and review IDs")
    if ids != reviewed:
        raise ValueError("Review IDs differ from candidate order")
    if any(row["human_label"] != "normal" or not row["reviewer"].strip()
           or not row["human_reason"].strip() for row in reviews):
        raise ValueError("Incomplete Human Normal review")
    if any(row["window_id"] != candidate["window_id"] or
           row["event_ids_sha256"] != candidate["event_ids_sha256"]
           for row, candidate in zip(reviews, candidates)):
        raise ValueError("Review source digest does not match candidates")

    # A read-only SQLite transaction gives a stable snapshot while detector runs.
    with sqlite3.connect("file:" + str(source) + "?mode=ro", uri=True) as db:
        db.execute("BEGIN")
        events = [json.loads(item[0]) for item in
                  db.execute("SELECT json FROM events ORDER BY time,id")]
    wanted = set(ids)
    by_id = {window["window_id"]: window for window in windows(events)
             if window["window_id"] in wanted}
    if len(by_id) != 5000:
        raise ValueError("Some reviewed windows cannot be reconstructed")
    selected = []
    for candidate in candidates:
        window = by_id[candidate["window_id"]]
        expected = (candidate["host"], candidate["window_start_utc"],
                    candidate["window_end_utc"], int(candidate["event_count"]))
        observed = (window["host"], window["window_start"],
                    window["window_end"], window["event_count"])
        event_hash = hashlib.sha256("\n".join(sorted(
            event["event_id"] for event in window["events"])).encode()).hexdigest()
        if observed != expected or event_hash != candidate["event_ids_sha256"]:
            raise ValueError("Source events changed for " + candidate["window_id"])
        selected.append(window)
    return selected, freeze


def nonoverlapping(windows_: list[dict]) -> list[dict]:
    chosen = []
    last_end: dict[str, str] = {}
    for window in sorted(windows_, key=lambda w: (w["window_start"], w["host"])):
        if window["window_start"] < last_end.get(window["host"], ""):
            continue
        chosen.append(window)
        last_end[window["host"]] = window["window_end"]
    return chosen


def split(windows_: list[dict]) -> tuple[list[dict], list[dict], list[dict]]:
    n = len(windows_)
    a, b = int(n * 0.70), int(n * 0.85)
    train, calibration, diagnostic = windows_[:a], windows_[a:b], windows_[b:]
    if min(map(len, (train, calibration, diagnostic))) < 100:
        raise ValueError("Not enough nonoverlapping windows for chronological split")
    event_sets = [{event["event_id"] for window in part for event in window["events"]}
                  for part in (train, calibration, diagnostic)]
    if any(event_sets[i] & event_sets[j] for i, j in ((0, 1), (0, 2), (1, 2))):
        raise ValueError("Event ID leakage across chronological splits")
    return train, calibration, diagnostic


def train(args: argparse.Namespace) -> dict:
    reviewed_windows, freeze = validated_windows(
        args.source, args.candidates, args.reviews, args.freeze)
    independent = nonoverlapping(reviewed_windows)
    train_windows, calibration, diagnostic = split(independent)
    baseline = baseline_of([event for window in train_windows
                            for event in window["events"]])
    x_train, keys = matrix(train_windows, baseline)
    x_calibration, _ = matrix(calibration, baseline, keys)
    x_diagnostic, _ = matrix(diagnostic, baseline, keys)
    scaler = StandardScaler().fit(x_train)
    x_train = scaler.transform(x_train)
    x_calibration = scaler.transform(x_calibration)
    x_diagnostic = scaler.transform(x_diagnostic)
    if not all(np.isfinite(x).all() for x in
               (x_train, x_calibration, x_diagnostic)):
        raise ValueError("Feature matrix contains nonfinite values")

    pilot = json.loads(args.pilot_summary.read_text(encoding="utf-8"))
    parameters = {name: pilot["validation_metrics"][name]["parameters"]
                  for name in ("iforest", "knn", "ocsvm")}
    constructors = {"iforest": IsolationForest, "knn": NearestNeighbors,
                    "ocsvm": OneClassSVM}
    models, thresholds, references = {}, {}, {}
    diagnostic_votes = {}
    diagnostic_scores = {}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        for name, constructor in constructors.items():
            model = constructor(**parameters[name]).fit(x_train)
            cal_scores = scores(name, model, x_calibration)
            diagnostic_scores[name] = scores(name, model, x_diagnostic)
            models[name] = model
            thresholds[name] = float(np.quantile(cal_scores, 0.95))
            references[name] = cal_scores
            diagnostic_votes[name] = diagnostic_scores[name] > thresholds[name]
    soft_cal = np.mean([ranks(references[name], references[name])
                        for name in models], axis=0)
    soft_diag = np.mean([ranks(references[name], diagnostic_scores[name])
                         for name in models], axis=0)
    soft_threshold = float(np.quantile(soft_cal, 0.95))
    hard_diag = np.sum(list(diagnostic_votes.values()), axis=0) >= 2
    soft_flag = soft_diag > soft_threshold

    active_sha = sha256(args.active_model)
    review_sha = sha256(args.reviews)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = args.output_root / (stamp + "-" + review_sha[:8])
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    artifact = {
        "status": "shadow_candidate_not_active_pending_later_attack_test",
        "schema_version": 2,
        "baseline": baseline, "keys": keys, "scaler": scaler,
        "models": models, "thresholds": thresholds,
        "references": references, "soft_threshold": soft_threshold,
        "training_review_sha256": review_sha,
        "active_model_sha256_at_training": active_sha,
    }
    model_path = out / "models.joblib"
    joblib.dump(artifact, model_path)
    summary = {
        "status": artifact["status"],
        "reviewed_normal_windows": len(reviewed_windows),
        "nonoverlapping_windows": len(independent),
        "overlapping_windows_excluded": len(reviewed_windows) - len(independent),
        "split": {"train": len(train_windows), "calibration": len(calibration),
                  "diagnostic": len(diagnostic)},
        "split_ranges_utc": {
            "train": [train_windows[0]["window_start"], train_windows[-1]["window_end"]],
            "calibration": [calibration[0]["window_start"], calibration[-1]["window_end"]],
            "diagnostic": [diagnostic[0]["window_start"], diagnostic[-1]["window_end"]],
        },
        "reviewers_as_recorded": freeze["reviewers_as_recorded"],
        "feature_count": len(keys), "feature_names": keys,
        "pilot_hyperparameters_reused": parameters,
        "normal_calibration_quantile": 0.95,
        "normal_only_diagnostic_flags": {
            **{name: int(v.sum()) for name, v in diagnostic_votes.items()},
            "hard_voting": int(hard_diag.sum()), "soft_voting": int(soft_flag.sum()),
            "diagnostic_windows": len(diagnostic),
        },
        "input_sha256": {"human_review_csv": review_sha,
                          "candidate_csv": sha256(args.candidates),
                          "pilot_summary": sha256(args.pilot_summary),
                          "active_model_at_training": active_sha},
        "candidate_model_sha256": sha256(model_path),
        "limitations": [
            "Only two routine service patterns on one host are represented.",
            "Normal-only diagnostic flags do not measure attack recall, precision, or F1.",
            "Chronological diagnostic windows still share operational context.",
            "A later independently labeled attack test is required before deployment.",
        ],
    }
    (out / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for path in out.iterdir():
        path.chmod(0o600)
    return {"candidate_dir": str(out), **summary}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    packet = RUNTIME / "review_packets/normal_candidate_20261206"
    parser.add_argument("--source", type=Path, default=RUNTIME / "live/events.sqlite")
    parser.add_argument("--candidates", type=Path, default=packet / "normal_candidates.csv")
    parser.add_argument("--reviews", type=Path,
                        default=packet / "human_freeze_20261207/human_normal_5000.csv")
    parser.add_argument("--freeze", type=Path,
                        default=packet / "human_freeze_20261207/review_freeze.json")
    parser.add_argument("--pilot-summary", type=Path, default=RUNTIME / "active/summary.json")
    parser.add_argument("--active-model", type=Path, default=RUNTIME / "active/models.joblib")
    parser.add_argument("--output-root", type=Path,
                        default=RUNTIME / "learning/normal_5000_candidates")
    print(json.dumps(train(parser.parse_args()), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
