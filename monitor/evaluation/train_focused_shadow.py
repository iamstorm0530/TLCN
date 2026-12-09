"""Train a focused, inactive three-model candidate on reviewed Normal windows.

Earlier Human packets and the old campaign are development evidence. Only a
later campaign collected after this artifact is locked can be a final test.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

from train_auth_review_shadow import (
    RUNTIME, evenly_spaced, event_ids, reviewed_auth, split_auth_normal,
)
from train_auth_supplement_shadow import supplemental_review
from train_normal_shadow import nonoverlapping, split, validated_windows

sys.path.insert(0, str(RUNTIME))
from events import read_jsonl  # noqa: E402
from models import baseline_of, matrix, metrics, predict, ranks, scores  # noqa: E402


KEYS = sorted((
    "failed_login_count", "invalid_user_count", "success_after_fail",
    "sudo_fail_count", "service_error_count", "service_start_burst_10s",
))


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def score_group(artifact: dict, windows: list[dict], labels: list[int]) -> dict:
    if not windows:
        return {"windows": 0}
    rows = predict(artifact, windows)
    y = np.asarray(labels, dtype=int)
    output = {"windows": len(windows), "normal": int(sum(y == 0)),
              "anomaly": int(sum(y == 1))}
    for name in (*artifact["models"], "hard_voting", "soft_voting"):
        values = [int(row["votes"][name] if name in artifact["models"]
                      else row[name]) for row in rows]
        output[name] = metrics(y, values)
    return output


def train(args: argparse.Namespace) -> dict:
    base, _ = validated_windows(
        args.source, args.candidates, args.reviews, args.freeze)
    base_fit, base_cal, base_diag = split(nonoverlapping(base))
    auth_normal, auth_anomaly, _ = reviewed_auth(args.auth_frozen)
    auth_fit, auth_cal, auth_diag, auth_context, _ = split_auth_normal(
        auth_normal, "include")
    supplement, _ = supplemental_review(args.supplement_frozen)
    supp_fit, supp_cal, supp_diag = supplement[:6], supplement[6:8], supplement[8:]
    fit = evenly_spaced(base_fit, 280) + auth_fit + supp_fit
    calibration = evenly_spaced(base_cal, 60) + auth_cal + supp_cal
    groups = (fit, calibration, base_diag, auth_diag, auth_context,
              auth_anomaly, supp_diag)
    ids = [event_ids(group) for group in groups]
    if any(ids[i] & ids[j] for i in range(len(ids)) for j in range(i + 1, len(ids))):
        raise ValueError("Source event overlaps fit, calibration, or diagnostics")
    if event_ids(base) & event_ids(auth_normal + auth_anomaly + supplement):
        raise ValueError("The 5,000 Normal packet overlaps auth reviews")

    baseline = baseline_of([e for w in fit for e in w["events"]])
    x_fit, _ = matrix(fit, baseline, KEYS)
    x_cal, _ = matrix(calibration, baseline, KEYS)
    scaler = StandardScaler().fit(x_fit)
    x_fit, x_cal = scaler.transform(x_fit), scaler.transform(x_cal)
    if not np.isfinite(x_fit).all() or not np.isfinite(x_cal).all():
        raise ValueError("Nonfinite focused features")
    pilot = json.loads(args.pilot_summary.read_text(encoding="utf-8"))
    constructors = {"iforest": IsolationForest, "knn": NearestNeighbors,
                    "ocsvm": OneClassSVM}
    artifact = {"status": "focused_shadow_locked_for_new_campaign",
                "schema_version": 2, "baseline": baseline, "keys": KEYS,
                "scaler": scaler, "models": {}, "thresholds": {},
                "references": {}}
    for name, constructor in constructors.items():
        params = pilot["validation_metrics"][name]["parameters"]
        model = constructor(**params).fit(x_fit)
        cal_scores = scores(name, model, x_cal)
        artifact["models"][name] = model
        artifact["thresholds"][name] = float(np.quantile(cal_scores, .95))
        artifact["references"][name] = cal_scores
    cal_soft = np.mean([ranks(artifact["references"][name],
                              artifact["references"][name])
                        for name in constructors], axis=0)
    artifact["soft_threshold"] = float(np.quantile(cal_soft, .95))

    old = args.old_campaign
    old_freeze = json.loads((old / "freeze.json").read_text(encoding="utf-8"))
    if old_freeze.get("status") != "independent_human_review_frozen":
        raise ValueError("Old diagnostic packet is not frozen")
    for name, expected in old_freeze["sha256"].items():
        if sha256(old / name) != expected:
            raise ValueError("Old diagnostic packet checksum changed")
    old_windows = read_jsonl(old / "windows.jsonl")
    old_labels = read_jsonl(old / "labels.jsonl")
    if (len(old_windows) != len(old_labels)
            or [w["window_id"] for w in old_windows]
            != [label["window_id"] for label in old_labels]
            or any(label["review_status"] != "reviewed_by_independent_member"
                   for label in old_labels)
            or event_ids(old_windows) & set().union(*ids)):
        raise ValueError("Old development campaign is invalid or overlaps fit data")
    diagnostics = {
        "base_normal": score_group(artifact, base_diag, [0] * len(base_diag)),
        "first_auth_normal": score_group(
            artifact, auth_diag + auth_context,
            [0] * (len(auth_diag) + len(auth_context))),
        "first_auth_anomaly": score_group(
            artifact, auth_anomaly, [1] * len(auth_anomaly)),
        "supplement_normal": score_group(
            artifact, supp_diag, [0] * len(supp_diag)),
        "old_campaign_development_only": score_group(
            artifact, old_windows, [row["label"] for row in old_labels]),
    }
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = args.output_root / (stamp + "-" + sha256(args.supplement_frozen / "freeze.json")[:8])
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    model_path = output / "models.joblib"
    joblib.dump(artifact, model_path)
    result = {"status": artifact["status"], "candidate_dir": str(output),
              "model_sha256": sha256(model_path), "focused_features": KEYS,
              "fit_windows": len(fit), "calibration_windows": len(calibration),
              "thresholds": artifact["thresholds"],
              "soft_threshold": artifact["soft_threshold"],
              "input_sha256": {
                  "normal_review_freeze": sha256(args.freeze),
                  "first_auth_freeze": sha256(args.auth_frozen / "freeze.json"),
                  "second_auth_freeze": sha256(args.supplement_frozen / "freeze.json"),
                  "old_campaign_freeze": sha256(old / "freeze.json"),
                  "pilot_summary": sha256(args.pilot_summary)},
              "diagnostics": diagnostics,
              "limitations": [
                  "Feature selection used prior Human packets and the old campaign.",
                  "All diagnostics are development results, not final test results.",
                  "Normal windows and scripted attacks come from one lab host.",
                  "The active detector is unchanged; a new Human-labeled campaign is required.",
              ]}
    (output / "summary.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for path in output.iterdir():
        path.chmod(0o600)
    return result


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    base = RUNTIME / "review_packets/normal_candidate_20261206"
    p.add_argument("--source", type=Path, default=RUNTIME / "live/events.sqlite")
    p.add_argument("--candidates", type=Path, default=base / "normal_candidates.csv")
    p.add_argument("--reviews", type=Path, default=base / "human_freeze_20261207/human_normal_5000.csv")
    p.add_argument("--freeze", type=Path, default=base / "human_freeze_20261207/review_freeze.json")
    p.add_argument("--auth-frozen", type=Path, required=True)
    p.add_argument("--supplement-frozen", type=Path, required=True)
    p.add_argument("--old-campaign", type=Path, required=True)
    p.add_argument("--pilot-summary", type=Path, default=RUNTIME / "active/summary.json")
    p.add_argument("--output-root", type=Path, default=RUNTIME / "learning/focused_candidates")
    result = train(p.parse_args())
    print(json.dumps({"candidate_dir": result["candidate_dir"],
                      "model_sha256": result["model_sha256"],
                      "diagnostics": result["diagnostics"]},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
