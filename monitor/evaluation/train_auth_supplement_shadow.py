"""Train inactive KNN/OCSVM candidates with a second frozen Human auth packet.

The ten new Normal windows are split chronologically before fitting. This is a
development experiment, not a final test, and never updates the active model.
"""
from __future__ import annotations

import argparse
import json
import warnings
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

from train_auth_review_shadow import (
    RUNTIME, count_flags, evenly_spaced, event_ids, reviewed_auth, sha256,
    split_auth_normal,
)
from train_normal_shadow import nonoverlapping, split, validated_windows

import sys
sys.path.insert(0, str(RUNTIME))
from events import read_jsonl  # noqa: E402
from models import baseline_of, matrix, scores  # noqa: E402


def supplemental_review(frozen: Path) -> tuple[list[dict], dict]:
    report = json.loads((frozen / "freeze.json").read_text(encoding="utf-8"))
    if (report.get("status") != "independent_human_auth_review_frozen"
            or report.get("windows") != 10
            or report.get("normal_windows") != 10
            or report.get("anomaly_windows") != 0):
        raise ValueError("Expected ten independently reviewed Normal windows")
    for name, digest in report["sha256"].items():
        if sha256(frozen / name) != digest:
            raise ValueError("Supplement checksum mismatch: " + name)
    windows = read_jsonl(frozen / "windows.jsonl")
    labels = read_jsonl(frozen / "labels.jsonl")
    if (len(windows) != 10 or len(labels) != 10
            or len(nonoverlapping(windows)) != 10
            or [w["window_id"] for w in windows] != [l["window_id"] for l in labels]
            or any(l.get("review_status") != "reviewed_by_independent_member"
                   or l.get("label") != 0 for l in labels)):
        raise ValueError("Supplement has missing, overlapping, or unreviewed windows")
    return sorted(windows, key=lambda w: (w["window_start"], w["window_id"])), report


def train(args: argparse.Namespace) -> dict:
    base, _ = validated_windows(
        args.source, args.candidates, args.reviews, args.freeze)
    base_train, base_calibration, base_diagnostic = split(nonoverlapping(base))
    auth_normal, auth_anomaly, auth_report = reviewed_auth(args.auth_frozen)
    auth_fit, auth_cal, auth_diag, auth_context, auth_counts = split_auth_normal(
        auth_normal, "include")
    supplement, supplement_report = supplemental_review(args.supplement_frozen)
    if event_ids(base) & event_ids(auth_normal + auth_anomaly + supplement):
        raise ValueError("Auth data reuses 5,000 Normal source events")
    if event_ids(auth_normal + auth_anomaly) & event_ids(supplement):
        raise ValueError("Supplement reuses first auth packet events")

    if args.supplement_policy == "include":
        supplement_fit, supplement_cal, supplement_diag = (
            supplement[:6], supplement[6:8], supplement[8:])
    else:
        supplement_fit, supplement_cal, supplement_diag = [], [], supplement
    service_fit = evenly_spaced(base_train, 280)
    service_cal = evenly_spaced(base_calibration, 60)
    fit = service_fit + auth_fit + supplement_fit
    calibration = service_cal + auth_cal + supplement_cal
    # All reported diagnostic groups must be disjoint from fit/calibration.
    groups = [fit, calibration, auth_diag, auth_context, auth_anomaly,
              supplement_diag, base_diagnostic]
    group_events = [event_ids(group) for group in groups]
    for i in range(len(groups)):
        for j in range(i + 1, len(groups)):
            if group_events[i] & group_events[j]:
                raise ValueError("Source-event leakage across model/evaluation groups")

    baseline = baseline_of([e for window in fit for e in window["events"]])
    x_fit, keys = matrix(fit, baseline)
    x_cal, _ = matrix(calibration, baseline, keys)
    scaler = StandardScaler().fit(x_fit)
    x_fit, x_cal = scaler.transform(x_fit), scaler.transform(x_cal)
    if not np.isfinite(x_fit).all() or not np.isfinite(x_cal).all():
        raise ValueError("Nonfinite fit or calibration features")
    pilot = json.loads(args.pilot_summary.read_text(encoding="utf-8"))
    parameters = {name: pilot["validation_metrics"][name]["parameters"]
                  for name in ("knn", "ocsvm")}
    models, thresholds, references, diagnostics = {}, {}, {}, {}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        for name, constructor in (("knn", NearestNeighbors),
                                  ("ocsvm", OneClassSVM)):
            model = constructor(**parameters[name]).fit(x_fit)
            reference = scores(name, model, x_cal)
            threshold = float(np.quantile(reference, 0.95))
            models[name], references[name], thresholds[name] = (
                model, reference, threshold)
            diagnostics[name] = {
                "base_normal": {"flagged": count_flags(name, model, threshold,
                    base_diagnostic, baseline, keys, scaler), "total": len(base_diagnostic)},
                "auth_normal_clean": {"flagged": count_flags(name, model, threshold,
                    auth_diag, baseline, keys, scaler), "total": len(auth_diag)},
                "auth_normal_contextual": {"flagged": count_flags(name, model, threshold,
                    auth_context, baseline, keys, scaler), "total": len(auth_context)},
                "auth_anomaly_development": {"flagged": count_flags(name, model, threshold,
                    auth_anomaly, baseline, keys, scaler), "total": len(auth_anomaly)},
                "supplement_normal_diagnostic": {"flagged": count_flags(
                    name, model, threshold, supplement_diag, baseline, keys, scaler),
                    "total": len(supplement_diag)},
            }

    status = "shadow_knn_ocsvm_auth_supplement_development_not_active"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = args.output_root / (stamp + "-" + args.supplement_policy + "-"
                                 + sha256(args.supplement_frozen / "freeze.json")[:8])
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    artifact = {"status": status, "schema_version": 2, "baseline": baseline,
                "keys": keys, "scaler": scaler, "models": models,
                "thresholds": thresholds, "references": references,
                "fit_auth_review_sha256": sha256(args.auth_frozen / "freeze.json"),
                "fit_supplement_review_sha256": sha256(
                    args.supplement_frozen / "freeze.json")}
    model_path = output / "models.joblib"
    joblib.dump(artifact, model_path)
    summary = {
        "status": status,
        "context_policy_first_packet": "include",
        "supplement_policy": args.supplement_policy,
        "human_review": {"first_packet_normal": len(auth_normal),
            "first_packet_anomaly": len(auth_anomaly),
            "supplement_normal": len(supplement),
            "first_workbook_sha256": auth_report["source_workbook_sha256"],
            "supplement_workbook_sha256": supplement_report["source_workbook_sha256"],
            "reviewer_provenance_basis": "User attestation; identity not software-verified"},
        "fit": {"service_normal": len(service_fit),
                "first_auth_normal": len(auth_fit),
                "supplement_normal": len(supplement_fit)},
        "calibration": {"service_normal": len(service_cal),
                        "first_auth_normal": len(auth_cal),
                        "supplement_normal": len(supplement_cal)},
        "diagnostic": {"base_normal": len(base_diagnostic),
                       "first_auth_normal_clean": len(auth_diag),
                       "first_auth_normal_contextual": len(auth_context),
                       "first_auth_anomaly_development": len(auth_anomaly),
                       "supplement_normal": len(supplement_diag)},
        "first_auth_contextual_split": auth_counts,
        "supplement_window_ids": {"fit": [w["window_id"] for w in supplement_fit],
                                  "calibration": [w["window_id"] for w in supplement_cal],
                                  "diagnostic": [w["window_id"] for w in supplement_diag]},
        "feature_count": len(keys), "train_only_scaler": True,
        "no_event_id_reuse": True,
        "hyperparameters_from_pilot": parameters,
        "threshold_rule": "95th percentile of Normal-only calibration scores; strict >",
        "thresholds": thresholds, "diagnostic_flags": diagnostics,
        "input_sha256": {"base_review_freeze": sha256(args.freeze),
            "first_auth_review_freeze": sha256(args.auth_frozen / "freeze.json"),
            "supplement_review_freeze": sha256(args.supplement_frozen / "freeze.json"),
            "pilot_summary": sha256(args.pilot_summary),
            "active_model_at_training": sha256(args.active_model)},
        "candidate_model_sha256": sha256(model_path),
        "limitations": [
            "Developmental comparison; not an independent final test.",
            "The first auth anomaly packet informed earlier design choices.",
            "The supplemental control windows follow a repeated scripted pattern.",
            "The active detector is unchanged.",
        ],
    }
    (output / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for path in output.iterdir():
        path.chmod(0o600)
    return {"candidate_dir": str(output), **summary}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    base = RUNTIME / "review_packets/normal_candidate_20261206"
    parser.add_argument("--source", type=Path, default=RUNTIME / "live/events.sqlite")
    parser.add_argument("--candidates", type=Path, default=base / "normal_candidates.csv")
    parser.add_argument("--reviews", type=Path,
                        default=base / "human_freeze_20261207/human_normal_5000.csv")
    parser.add_argument("--freeze", type=Path,
                        default=base / "human_freeze_20261207/review_freeze.json")
    parser.add_argument("--auth-frozen", type=Path, required=True)
    parser.add_argument("--supplement-frozen", type=Path, required=True)
    parser.add_argument("--supplement-policy", choices=("include", "exclude"),
                        default="include")
    parser.add_argument("--pilot-summary", type=Path,
                        default=RUNTIME / "active/summary.json")
    parser.add_argument("--active-model", type=Path,
                        default=RUNTIME / "active/models.joblib")
    parser.add_argument("--output-root", type=Path,
                        default=RUNTIME / "learning/auth_review_candidates")
    print(json.dumps(train(parser.parse_args()), ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
