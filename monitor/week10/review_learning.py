"""Retrain a shadow triage model from human-reviewed flagged windows.

This does not change the detector, model flags, source logs, or ground truth.
Only an administrator can later decide whether a candidate should be used.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
SOURCE_DB = ROOT / "live/events.sqlite"
REVIEW_DB = ROOT / "live/human_reviews.sqlite"
ACTIVE_MODEL = ROOT / "active/models.joblib"
LEARNING = ROOT / "learning"
FEATURES = ("hard", "soft", "soft_score", "vote_iforest", "vote_knn",
            "vote_ocsvm", "log_count", "failed_ssh", "successful_ssh",
            "denied_sudo", "service_errors", "source_ip_count", "user_count")
MIN_TRAIN_PER_CLASS = 10
MIN_TEST_PER_CLASS = 5


def utc_seconds(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def numeric(value: object) -> float:
    try:
        result = float(value)
    except (TypeError, ValueError):
        return 0.0
    return result if math.isfinite(result) else 0.0


def features(scored: dict, events: list[dict]) -> list[float]:
    votes = scored.get("votes") or {}
    failed = sum(e.get("source_type") == "ssh" and e.get("outcome") == "failure"
                 for e in events)
    success = sum(e.get("source_type") == "ssh" and e.get("outcome") == "success"
                  for e in events)
    sudo = sum(e.get("source_type") == "sudo" and e.get("outcome") == "failure"
               for e in events)
    service = sum(e.get("source_type") == "service" and e.get("outcome") == "failure"
                  for e in events)
    return [float(bool(scored.get("hard_voting"))), float(bool(scored.get("soft_voting"))),
            numeric(scored.get("soft_score")), float(bool(votes.get("iforest"))),
            float(bool(votes.get("knn"))), float(bool(votes.get("ocsvm"))),
            math.log1p(len(events)), float(failed), float(success), float(sudo),
            float(service), float(len({e["src_ip"] for e in events if e.get("src_ip")})),
            float(len({e["user"] for e in events if e.get("user")}))]


def reviewed_examples(source_path: Path = SOURCE_DB, review_path: Path = REVIEW_DB,
                      model_path: Path = ACTIVE_MODEL) -> tuple[list[dict], dict]:
    model_sha = hashlib.sha256(model_path.read_bytes()).hexdigest()
    if not review_path.exists():
        return [], {"active_model_sha256": model_sha, "excluded": {}}
    reviews = sqlite3.connect("file:" + str(review_path) + "?mode=ro", uri=True)
    source = sqlite3.connect("file:" + str(source_path) + "?mode=ro", uri=True)
    excluded = Counter()
    examples = []
    try:
        rows = reviews.execute("SELECT id, window_id, decision, model_sha256 "
                               "FROM human_review r WHERE id=(SELECT MAX(id) "
                               "FROM human_review WHERE window_id=r.window_id) "
                               "ORDER BY id").fetchall()
        for review_id, window_id, decision, reviewed_sha in rows:
            if decision not in ("actionable", "routine"):
                excluded["undetermined"] += 1
                continue
            if reviewed_sha != model_sha:
                excluded["other_model_version"] += 1
                continue
            row = source.execute("SELECT json FROM scored WHERE id=?", (window_id,)).fetchone()
            if not row:
                excluded["missing_score"] += 1
                continue
            scored = json.loads(row[0])
            if not (scored.get("hard_voting") or scored.get("soft_voting")):
                excluded["not_flagged"] += 1
                continue
            start = utc_seconds(scored["window_start"])
            end = utc_seconds(scored["window_end"])
            event_rows = source.execute("SELECT json FROM events WHERE host=? AND time>=? "
                                        "AND time<? ORDER BY time,id LIMIT 5001",
                                        (scored["host"], start, end)).fetchall()
            events = [json.loads(item[0]) for item in event_rows]
            if len(events) != int(scored.get("event_count") or 0) or len(events) > 5000:
                excluded["incomplete_source_logs"] += 1
                continue
            examples.append({"review_id": review_id, "window_id": window_id,
                             "host": scored["host"], "start": start, "end": end,
                             "label": int(decision == "actionable"),
                             "features": features(scored, events)})
    finally:
        reviews.close()
        source.close()
    return examples, {"active_model_sha256": model_sha, "excluded": dict(excluded)}


def nonoverlapping(examples: list[dict]) -> tuple[list[dict], int]:
    selected = []
    last_end = {}
    for item in sorted(examples, key=lambda row: (row["start"], row["host"])):
        if item["start"] < last_end.get(item["host"], float("-inf")):
            continue
        selected.append(item)
        last_end[item["host"]] = item["end"]
    return selected, len(examples) - len(selected)


def split_status(examples: list[dict]) -> tuple[list[dict], list[dict], dict]:
    selected, overlap_count = nonoverlapping(examples)
    split = int(len(selected) * 0.7)
    train, test = selected[:split], selected[split:]
    train_counts = Counter(item["label"] for item in train)
    test_counts = Counter(item["label"] for item in test)
    ready = all(train_counts[value] >= MIN_TRAIN_PER_CLASS and
                test_counts[value] >= MIN_TEST_PER_CLASS for value in (0, 1))
    status = {"reviewed_flagged_windows": len(examples),
              "nonoverlapping_windows": len(selected),
              "overlapping_windows_excluded": overlap_count,
              "train_routine": train_counts[0], "train_actionable": train_counts[1],
              "test_routine": test_counts[0], "test_actionable": test_counts[1],
              "minimum_train_per_class": MIN_TRAIN_PER_CLASS,
              "minimum_test_per_class": MIN_TEST_PER_CLASS,
              "ready_for_shadow_training": ready}
    return train, test, status


def train_if_ready(train: list[dict], test: list[dict], status: dict,
                   model_sha: str, output_root: Path = LEARNING) -> dict:
    if not status["ready_for_shadow_training"]:
        return {**status, "result": "waiting_for_human_reviews"}
    import joblib
    import numpy as np
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
    from sklearn.preprocessing import StandardScaler

    digest_input = {"model_sha256": model_sha,
                    "train": [row["review_id"] for row in train],
                    "test": [row["review_id"] for row in test]}
    digest = hashlib.sha256(json.dumps(digest_input, sort_keys=True).encode()).hexdigest()
    output_root.mkdir(parents=True, exist_ok=True)
    output_root.chmod(0o700)
    marker = output_root / "last_dataset_sha256"
    if marker.exists() and marker.read_text().strip() == digest:
        return {**status, "result": "already_trained_for_these_reviews"}
    x_train = np.array([row["features"] for row in train], dtype=float)
    y_train = np.array([row["label"] for row in train])
    x_test = np.array([row["features"] for row in test], dtype=float)
    y_test = np.array([row["label"] for row in test])
    scaler = StandardScaler().fit(x_train)
    classifier = LogisticRegression(class_weight="balanced", max_iter=1000,
                                    random_state=42).fit(scaler.transform(x_train), y_train)
    predicted = classifier.predict(scaler.transform(x_test))
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_test, predicted, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y_test, predicted, labels=[0, 1]).ravel()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    candidate_dir = output_root / "candidates" / (stamp + "-" + digest[:8])
    candidate_dir.mkdir(parents=True, exist_ok=False)
    candidate_dir.chmod(0o700)
    joblib.dump({"scaler": scaler, "classifier": classifier,
                 "feature_names": FEATURES, "active_model_sha256": model_sha,
                 "status": "shadow_candidate_not_active"}, candidate_dir / "triage.joblib")
    result = {**status, "result": "shadow_candidate_created",
              "candidate_dir": str(candidate_dir), "dataset_sha256": digest,
              "active_model_sha256": model_sha, "feature_names": FEATURES,
              "train_review_ids": [row["review_id"] for row in train],
              "test_review_ids": [row["review_id"] for row in test],
              "test_metrics": {"tn": int(tn), "fp": int(fp), "fn": int(fn),
                               "tp": int(tp), "precision": float(precision),
                               "recall": float(recall), "f1": float(f1)},
              "limitation": "Flagged-window triage only; this does not measure missed unflagged attacks."}
    (candidate_dir / "summary.json").write_text(json.dumps(result, indent=2))
    marker.write_text(digest)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train-if-ready", action="store_true")
    args = parser.parse_args()
    examples, metadata = reviewed_examples()
    train, test, status = split_status(examples)
    status.update(metadata)
    if args.train_if_ready:
        status = train_if_ready(train, test, status, metadata["active_model_sha256"])
    print(json.dumps(status, indent=2))


if __name__ == "__main__":
    main()
