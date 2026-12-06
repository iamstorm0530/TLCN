"""Read-only exploratory KNN/OCSVM retrain using already reviewed Normal controls."""
import hashlib
import json
import sys
import warnings
from pathlib import Path

import numpy as np
import joblib
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "evaluation"))
sys.path.insert(0, str(BASE / "runtime"))
from train_normal_shadow import validated_windows, nonoverlapping, split  # noqa: E402
from events import read_jsonl  # noqa: E402
from models import baseline_of, matrix, scores  # noqa: E402

runtime = BASE / "runtime"
review = runtime / "review_packets/normal_candidate_20261206"
base, _ = validated_windows(
    runtime / "live/events.sqlite", review / "normal_candidates.csv",
    review / "human_freeze_20261207/human_normal_5000.csv",
    review / "human_freeze_20261207/review_freeze.json")
base_train, base_cal, base_diag = split(nonoverlapping(base))

test = runtime / "review_packets/final_test_20261207_A_44"
freeze = json.loads((test / "freeze.json").read_text())
for name in ("windows.jsonl", "labels.jsonl"):
    assert hashlib.sha256((test / name).read_bytes()).hexdigest() == freeze["sha256"][name]
ws = read_jsonl(test / "windows.jsonl")
labels = {row["window_id"]: row for row in read_jsonl(test / "labels.jsonl")}
attack_events = {event["event_id"] for window in ws
                 if labels[window["window_id"]]["label"] == 1
                 for event in window["events"]}
normal = [window for window in ws
          if labels[window["window_id"]]["label"] == 0
          and not any(event["event_id"] in attack_events for event in window["events"])]
independent = nonoverlapping(normal)
supplement = [window for window in independent
              if not any(event["source_type"] == "sudo" and event["outcome"] == "failure"
                         for event in window["events"])]
train_events = {event["event_id"] for window in base for event in window["events"]}
assert not any(event["event_id"] in train_events
               for window in supplement for event in window["events"])
assert all(labels[window["window_id"]]["review_status"] == "reviewed_by_independent_member"
           for window in supplement)
auth_supplement = [window for window in supplement
                   if any(event["source_type"] in ("ssh", "sudo")
                          for event in window["events"])]
assert len(supplement) == 12 and len(auth_supplement) == 2

all_train = base_train + supplement
baseline = baseline_of([event for window in all_train for event in window["events"]])
x, keys = matrix(all_train, baseline)
scaler = StandardScaler().fit(x)
x_train = scaler.transform(x)
x_cal = scaler.transform(matrix(base_cal, baseline, keys)[0])
x_old = scaler.transform(matrix(ws, baseline, keys)[0])
x_diag = scaler.transform(matrix(base_diag, baseline, keys)[0])
y = np.array([labels[window["window_id"]]["label"] for window in ws])
variants = {}
diagnostics = {}

for k in (2, 5):
    knn = NearestNeighbors(n_neighbors=k, metric="euclidean").fit(x_train)
    cal = scores("knn", knn, x_cal)
    old = scores("knn", knn, x_old)
    threshold = float(np.quantile(cal, .95))
    pred = old > threshold
    name = f"knn_k{k}"
    variants[name] = {"model": knn, "threshold": threshold}
    diagnostics[name] = {
        "old_campaign_development_fp": int(sum(pred & (y == 0))),
        "old_campaign_development_fn": int(sum(~pred & (y == 1))),
        "service_only_diagnostic_flags": int(sum(scores("knn", knn, x_diag) > threshold)),
    }

for weight_fraction in (0, .1, .3):
    weights = np.ones(len(all_train))
    if weight_fraction:
        weights[len(base_train):] = len(base_train) * weight_fraction / len(supplement)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        ocsvm = OneClassSVM(kernel="rbf", nu=.01, gamma="auto").fit(
            x_train, sample_weight=weights)
    cal = scores("ocsvm", ocsvm, x_cal)
    old = scores("ocsvm", ocsvm, x_old)
    threshold = float(np.quantile(cal, .95))
    pred = old > threshold
    name = f"ocsvm_auth_weight_{weight_fraction}"
    variants[name] = {"model": ocsvm, "threshold": threshold}
    diagnostics[name] = {
        "old_campaign_development_fp": int(sum(pred & (y == 0))),
        "old_campaign_development_fn": int(sum(~pred & (y == 1))),
        "service_only_diagnostic_flags": int(sum(scores("ocsvm", ocsvm, x_diag) > threshold)),
    }

out = runtime / "learning/knn_ocsvm_auth_dev_20261207_A"
out.mkdir(parents=True, exist_ok=False, mode=0o700)
artifact = {
    "status": "exploratory_retrain_not_for_deployment",
    "baseline": baseline, "keys": keys, "scaler": scaler,
    "variants": variants,
    "reviewed_supplement_window_ids": [window["window_id"] for window in supplement],
}
model_path = out / "models.joblib"
joblib.dump(artifact, model_path)
summary = {
    "status": artifact["status"],
    "base_train": len(base_train), "base_calibration": len(base_cal),
    "base_diagnostic": len(base_diag),
    "supplement_normal_nonoverlap": len(supplement),
    "supplement_auth_normal_nonoverlap": len(auth_supplement),
    "supplement_excluded_sudo_failure": len(independent) - len(supplement),
    "diagnostics": diagnostics,
    "input_sha256": {
        "human_normal_5000": hashlib.sha256(
            (review / "human_freeze_20261207/human_normal_5000.csv").read_bytes()).hexdigest(),
        "supplement_labels": hashlib.sha256((test / "labels.jsonl").read_bytes()).hexdigest(),
        "supplement_windows": hashlib.sha256((test / "windows.jsonl").read_bytes()).hexdigest(),
        "active_model_unchanged_at_training": hashlib.sha256(
            (runtime / "active/models.joblib").read_bytes()).hexdigest(),
    },
    "artifact_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
    "limitations": [
        "Only two independent benign SSH windows were added to training.",
        "Old 44-window campaign has been reused for development; metrics are not independent test results.",
        "Service-only calibration cannot establish a false-positive rate on legitimate SSH/sudo.",
        "No trained variant is authorized for activation from this experiment.",
    ],
}
(out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
for path in out.iterdir():
    path.chmod(0o600)
print(json.dumps(summary, indent=2))
