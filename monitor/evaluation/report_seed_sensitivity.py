"""Rebuild focused training inputs and measure post-hoc IF seed sensitivity.

The locked candidate, Human labels, and active model are read only. Other two
models are deterministic and remain fixed while Isolation Forest is refitted.
These results describe stability; they must not be used to select a new model
against the already viewed held-out campaign.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

from lock_candidate import verify
from train_auth_review_shadow import evenly_spaced, event_ids, reviewed_auth, split_auth_normal
from train_auth_supplement_shadow import supplemental_review
from train_normal_shadow import nonoverlapping, split, validated_windows

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runtime"))
from events import read_jsonl  # noqa: E402
from models import baseline_of, matrix, metrics, predict, ranks, scores  # noqa: E402


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def scored(artifact: dict, windows: list[dict], truth: list[int]) -> dict:
    rows = predict(artifact, windows)
    y = np.asarray(truth, dtype=int)
    output = {}
    for method in ("iforest", "hard_voting", "soft_voting"):
        votes = [row["votes"][method] if method == "iforest" else row[method]
                 for row in rows]
        continuous = ([row["scores"]["iforest"] for row in rows]
                      if method == "iforest" else
                      [row["soft_score"] for row in rows]
                      if method == "soft_voting" else None)
        output[method] = metrics(y, votes, continuous)
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    base = ROOT / "runtime/review_packets/normal_candidate_20261206"
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--auth-frozen", type=Path, required=True)
    parser.add_argument("--supplement-frozen", type=Path, required=True)
    parser.add_argument("--heldout-frozen", type=Path, required=True)
    parser.add_argument("--heldout-metrics", type=Path, required=True)
    parser.add_argument("--source", type=Path, default=ROOT / "runtime/live/events.sqlite")
    parser.add_argument("--candidates", type=Path, default=base / "normal_candidates.csv")
    parser.add_argument("--reviews", type=Path, default=base / "human_freeze_20261207/human_normal_5000.csv")
    parser.add_argument("--freeze", type=Path, default=base / "human_freeze_20261207/review_freeze.json")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    verified = verify(args.candidate, ROOT)
    summary = json.loads((args.candidate / "summary.json").read_text(encoding="utf-8"))
    source_hashes = summary["input_sha256"]
    if (sha256(args.freeze) != source_hashes["normal_review_freeze"]
            or sha256(args.auth_frozen / "freeze.json") != source_hashes["first_auth_freeze"]
            or sha256(args.supplement_frozen / "freeze.json") != source_hashes["second_auth_freeze"]):
        raise ValueError("Training inputs differ from the locked candidate")
    report = json.loads(args.heldout_metrics.read_text(encoding="utf-8"))
    frozen = json.loads((args.heldout_frozen / "freeze.json").read_text(encoding="utf-8"))
    if frozen["status"] != "independent_human_review_frozen":
        raise ValueError("Held-out Human packet is not frozen")
    for name, digest in frozen["sha256"].items():
        if sha256(args.heldout_frozen / name) != digest:
            raise ValueError("Held-out packet checksum changed: " + name)
    if (report["reports"]["focused_candidate"]["model_sha256"] != verified["candidate_sha256"]
            or report["human_freeze_sha256"] != sha256(args.heldout_frozen / "freeze.json")
            or report["model_lock_sha256"] != sha256(args.candidate / "model_lock.json")):
        raise ValueError("Held-out metrics do not match the locked model and labels")
    heldout = read_jsonl(args.heldout_frozen / "windows.jsonl")
    labels = read_jsonl(args.heldout_frozen / "labels.jsonl")
    if (len(heldout) != 23 or len(labels) != 23
            or [w["window_id"] for w in heldout] != [l["window_id"] for l in labels]
            or any(l.get("review_status") != "reviewed_by_independent_member"
                   or l.get("label") not in (0, 1) for l in labels)):
        raise ValueError("Held-out labels are missing or misaligned")

    base_windows, _ = validated_windows(args.source, args.candidates, args.reviews, args.freeze)
    base_fit, base_cal, base_diag = split(nonoverlapping(base_windows))
    auth_normal, _, _ = reviewed_auth(args.auth_frozen)
    auth_fit, auth_cal, _, _, _ = split_auth_normal(auth_normal, "include")
    supplement, _ = supplemental_review(args.supplement_frozen)
    fit = evenly_spaced(base_fit, 280) + auth_fit + supplement[:6]
    calibration = evenly_spaced(base_cal, 60) + auth_cal + supplement[6:8]
    groups = (fit, calibration, base_diag, heldout)
    ids = [event_ids(group) for group in groups]
    if any(ids[i] & ids[j] for i in range(len(groups)) for j in range(i + 1, len(groups))):
        raise ValueError("Fit, calibration, diagnostic, and held-out source events overlap")
    if (len(fit), len(calibration), len(base_diag), len(heldout)) != (317, 69, 379, 23):
        raise ValueError("Focused input counts changed")

    artifact = joblib.load(args.candidate / "models.joblib")
    keys = sorted(("failed_login_count", "invalid_user_count", "service_error_count",
                   "service_start_burst_10s", "success_after_fail", "sudo_fail_count"))
    baseline = baseline_of([event for window in fit for event in window["events"]])
    if artifact["keys"] != keys or artifact["baseline"] != baseline:
        raise ValueError("Rebuilt focused baseline or feature order differs from the lock")
    x_fit, _ = matrix(fit, baseline, keys)
    x_fit = artifact["scaler"].transform(x_fit)
    x_cal, _ = matrix(calibration, baseline, keys)
    x_cal = artifact["scaler"].transform(x_cal)
    if not np.isfinite(x_fit).all() or not np.isfinite(x_cal).all():
        raise ValueError("Nonfinite focused features")
    params = artifact["models"]["iforest"].get_params()
    locked_seed = params["random_state"]
    if locked_seed != 42:
        raise ValueError("Locked candidate Isolation Forest seed changed")
    truth = [int(label["label"]) for label in labels]
    rows = []
    locked_variant = None
    for seed in (7, 42, 2026):
        model = IsolationForest(**{**params, "random_state": seed}).fit(x_fit)
        cal_scores = scores("iforest", model, x_cal)
        threshold = float(np.quantile(cal_scores, .95))
        methods = dict(artifact["models"], iforest=model)
        thresholds = dict(artifact["thresholds"], iforest=threshold)
        references = dict(artifact["references"], iforest=cal_scores)
        cal_soft = np.mean([ranks(references[name], references[name])
                            for name in ("iforest", "knn", "ocsvm")], axis=0)
        soft_threshold = float(np.quantile(cal_soft, .95))
        variant = {**artifact, "models": methods, "thresholds": thresholds,
                   "references": references, "soft_threshold": soft_threshold}
        test_metrics = scored(variant, heldout, truth)
        diagnostic_metrics = scored(variant, base_diag, [0] * len(base_diag))
        if seed == locked_seed:
            locked_variant = variant
            if (not np.allclose(cal_scores, artifact["references"]["iforest"], rtol=0, atol=1e-12)
                    or abs(threshold - artifact["thresholds"]["iforest"]) > 1e-12
                    or abs(soft_threshold - artifact["soft_threshold"]) > 1e-12):
                raise ValueError("Seed 42 did not reproduce the locked calibration")
            locked_metrics = report["reports"]["focused_candidate"]["metrics"]
            for method in ("iforest", "hard_voting", "soft_voting"):
                if any(test_metrics[method][key] != locked_metrics[method][key]
                       for key in ("tp", "tn", "fp", "fn")):
                    raise ValueError("Seed 42 did not reproduce the locked test")
        rows.append({"seed": seed, "iforest_threshold": threshold,
                     "knn_threshold": artifact["thresholds"]["knn"],
                     "ocsvm_threshold": artifact["thresholds"]["ocsvm"],
                     "soft_threshold": soft_threshold,
                     "heldout_23": test_metrics,
                     "diagnostic_normal_379": diagnostic_metrics})

    # Controlled post-hoc 2 x 2: fit both feature spaces on the same reviewed
    # 317 Normal windows, calibrate on the same 69, and score the same 23.
    # The original 31-feature model comparison has different training data and
    # therefore is not a controlled feature ablation.
    previous = joblib.load(args.candidate / "comparator_active.joblib")
    full_keys = previous["keys"]
    if len(full_keys) != 31 or len(keys) != 6 or locked_variant is None:
        raise ValueError("Expected 31-feature comparator and locked 6-feature model")
    full_fit, _ = matrix(fit, baseline, full_keys)
    full_cal, _ = matrix(calibration, baseline, full_keys)
    full_scaler = StandardScaler().fit(full_fit)
    full_fit = full_scaler.transform(full_fit)
    full_cal = full_scaler.transform(full_cal)
    if not np.isfinite(full_fit).all() or not np.isfinite(full_cal).all():
        raise ValueError("Nonfinite 31-feature matrix")
    constructors = {"iforest": IsolationForest, "knn": NearestNeighbors,
                    "ocsvm": OneClassSVM}
    full_artifact = {"status": "posthoc_controlled_ablation", "schema_version": 2,
                     "baseline": baseline, "keys": full_keys,
                     "scaler": full_scaler, "models": {}, "thresholds": {},
                     "references": {}}
    for name, constructor in constructors.items():
        model = constructor(**artifact["models"][name].get_params()).fit(full_fit)
        reference = scores(name, model, full_cal)
        full_artifact["models"][name] = model
        full_artifact["thresholds"][name] = float(np.quantile(reference, .95))
        full_artifact["references"][name] = reference
    full_soft = np.mean([ranks(full_artifact["references"][name],
                               full_artifact["references"][name])
                         for name in constructors], axis=0)
    full_artifact["soft_threshold"] = float(np.quantile(full_soft, .95))
    ablation = {
        "design": "posthoc_same_317_fit_69_calibration_23_heldout",
        "feature_spaces": {"full_31": full_keys, "focused_6": keys},
        "full_31": {"heldout_23": scored(full_artifact, heldout, truth),
                    "diagnostic_normal_379": scored(full_artifact, base_diag,
                                                     [0] * len(base_diag)),
                    "thresholds": full_artifact["thresholds"],
                    "soft_threshold": full_artifact["soft_threshold"]},
        "focused_6": {"heldout_23": scored(locked_variant, heldout, truth),
                      "diagnostic_normal_379": scored(locked_variant, base_diag,
                                                       [0] * len(base_diag)),
                      "thresholds": locked_variant["thresholds"],
                      "soft_threshold": locked_variant["soft_threshold"]},
    }

    result = {"phase": "posthoc_seed_sensitivity_not_model_selection",
              "locked_model_sha256": verified["candidate_sha256"],
              "heldout_metrics_sha256": sha256(args.heldout_metrics),
              "human_freeze_sha256": sha256(args.heldout_frozen / "freeze.json"),
              "fit_windows": len(fit), "calibration_windows": len(calibration),
              "diagnostic_normal_windows": len(base_diag),
              "heldout_windows": len(heldout),
              "controlled_ablation": ablation,
              "seeds": rows,
              "limitations": [
                  "Only Isolation Forest is stochastic; KNN and One-Class SVM are fixed.",
                  "These three seed variants are a post-hoc stability analysis on the already viewed campaign.",
                  "The locked seed-42 model and its original acceptance result are unchanged.",
                  "The controlled 31-feature refit is post-hoc, not a newly locked independent test.",
              ]}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    print(json.dumps({"output": str(args.output), "locked_model_sha256": verified["candidate_sha256"],
                      "seeds": [{"seed": row["seed"],
                                 "iforest_threshold": row["iforest_threshold"],
                                 "hard_voting": row["heldout_23"]["hard_voting"],
                                 "normal_diagnostic_fp": row["diagnostic_normal_379"]["hard_voting"]["fp"]}
                                for row in rows]}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
