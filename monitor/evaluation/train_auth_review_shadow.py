"""Train inactive KNN and OCSVM candidates from frozen Human Normal reviews.

The 61-window packet supplies developmental data, not an independent final test.
No active model, event database, or Human label is modified.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import warnings
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

RUNTIME = Path(__file__).resolve().parents[1] / "runtime"
sys.path.insert(0, str(RUNTIME))
from events import read_jsonl  # noqa: E402
from models import baseline_of, matrix, scores  # noqa: E402
from train_normal_shadow import (  # noqa: E402
    nonoverlapping, split, validated_windows,
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def event_ids(windows: list[dict]) -> set[str]:
    return {event["event_id"] for window in windows for event in window["events"]}


def evenly_spaced(items: list[dict], count: int) -> list[dict]:
    if count > len(items):
        raise ValueError("Insufficient service windows for balanced selection")
    indexes = np.linspace(0, len(items) - 1, count, dtype=int)
    if len(set(indexes)) != count:
        raise ValueError("Nonunique service-window selection")
    return [items[int(index)] for index in indexes]


def reviewed_auth(frozen: Path) -> tuple[list[dict], list[dict], dict]:
    report = json.loads((frozen / "freeze.json").read_text(encoding="utf-8"))
    if report["status"] != "independent_human_auth_review_frozen":
        raise ValueError("Human auth packet is not frozen")
    for name, expected in report["sha256"].items():
        if sha256(frozen / name) != expected:
            raise ValueError("Human auth packet checksum mismatch: " + name)
    windows = read_jsonl(frozen / "windows.jsonl")
    labels = read_jsonl(frozen / "labels.jsonl")
    if (len(windows) != len(labels) or len(windows) != 61
            or [w["window_id"] for w in windows] != [l["window_id"] for l in labels]):
        raise ValueError("Human auth packet rows are incomplete or out of order")
    if any(l["review_status"] != "reviewed_by_independent_member"
           or l["label"] not in (0, 1) for l in labels):
        raise ValueError("Human auth packet contains unreviewed labels")
    if len(nonoverlapping(windows)) != len(windows):
        raise ValueError("Overlapping auth windows cannot be split independently")
    normal = [window for window, label in zip(windows, labels) if label["label"] == 0]
    anomaly = [window for window, label in zip(windows, labels) if label["label"] == 1]
    if len(normal) != 45 or len(anomaly) != 16:
        raise ValueError("Unexpected Human label counts")
    return normal, anomaly, report


def split_auth_normal(normal: list[dict], policy: str
                      ) -> tuple[list[dict], list[dict], list[dict], list[dict], dict]:
    # A one-off denied sudo action or failed service is Human Normal but could
    # teach a one-class model to suppress the same signal in a real attack.
    contextual = sorted([w for w in normal if any(
        e["outcome"] == "failure" and e["source_type"] in ("sudo", "service")
        for e in w["events"])], key=lambda w: (w["window_start"], w["window_id"]))
    clean = sorted([w for w in normal if w not in contextual],
                   key=lambda w: (w["window_start"], w["window_id"]))
    if len(clean) != 40 or len(contextual) != 5:
        raise ValueError("Auth Normal signal distribution changed; review policy")
    train, calibration, diagnostic = clean[:28], clean[28:34], clean[34:]
    if policy == "include":
        train += contextual[:3]
        calibration += contextual[3:4]
        contextual_diagnostic = contextual[4:]
        context_counts = {"fit": 3, "calibration": 1, "diagnostic": 1}
    else:
        contextual_diagnostic = contextual
        context_counts = {"fit": 0, "calibration": 0, "diagnostic": 5}
    return train, calibration, diagnostic, contextual_diagnostic, context_counts


def count_flags(name: str, model: object, threshold: float,
                windows: list[dict], baseline: dict, keys: list[str],
                scaler: StandardScaler) -> int:
    if not windows:
        return 0
    x, _ = matrix(windows, baseline, keys)
    transformed = scaler.transform(x)
    if not np.isfinite(transformed).all():
        raise ValueError("Nonfinite diagnostic features")
    return int(np.sum(scores(name, model, transformed) > threshold))


def train(args: argparse.Namespace) -> dict:
    base, _ = validated_windows(
        args.source, args.candidates, args.reviews, args.freeze)
    base_independent = nonoverlapping(base)
    base_train, base_calibration, base_diagnostic = split(base_independent)
    auth_normal, auth_anomaly, auth_freeze = reviewed_auth(args.auth_frozen)
    auth_train, auth_calibration, auth_diagnostic, contextual, context_counts = (
        split_auth_normal(auth_normal, args.context_policy))
    auth_all = auth_normal + auth_anomaly
    if event_ids(base) & event_ids(auth_all):
        raise ValueError("Auth review reuses event IDs from the 5,000 Normal packet")
    groups = [auth_train, auth_calibration, auth_diagnostic, contextual, auth_anomaly]
    group_ids = [event_ids(group) for group in groups]
    if any(group_ids[i] & group_ids[j] for i in range(len(groups))
           for j in range(i + 1, len(groups))):
        raise ValueError("Auth review splits reuse source events")

    service_fit = evenly_spaced(base_train, 280)
    service_calibration = evenly_spaced(base_calibration, 60)
    fit = service_fit + auth_train
    calibration = service_calibration + auth_calibration
    if event_ids(fit) & event_ids(calibration):
        raise ValueError("Fit and calibration reuse source events")
    baseline = baseline_of([e for window in fit for e in window["events"]])
    x_fit, keys = matrix(fit, baseline)
    x_cal, _ = matrix(calibration, baseline, keys)
    scaler = StandardScaler().fit(x_fit)
    x_fit, x_cal = scaler.transform(x_fit), scaler.transform(x_cal)
    if not np.isfinite(x_fit).all() or not np.isfinite(x_cal).all():
        raise ValueError("Nonfinite fit/calibration features")

    pilot = json.loads(args.pilot_summary.read_text(encoding="utf-8"))
    parameters = {name: pilot["validation_metrics"][name]["parameters"]
                  for name in ("knn", "ocsvm")}
    models, thresholds, references, diagnostics = {}, {}, {}, {}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        for name, constructor in (("knn", NearestNeighbors), ("ocsvm", OneClassSVM)):
            model = constructor(**parameters[name]).fit(x_fit)
            reference = scores(name, model, x_cal)
            threshold = float(np.quantile(reference, 0.95))
            models[name], references[name], thresholds[name] = model, reference, threshold
            diagnostics[name] = {
                "base_normal": {"flagged": count_flags(name, model, threshold,
                    base_diagnostic, baseline, keys, scaler), "total": len(base_diagnostic)},
                "auth_normal_clean": {"flagged": count_flags(name, model, threshold,
                    auth_diagnostic, baseline, keys, scaler), "total": len(auth_diagnostic)},
                "auth_normal_contextual": {"flagged": count_flags(name, model, threshold,
                    contextual, baseline, keys, scaler), "total": len(contextual)},
                "auth_anomaly": {"flagged": count_flags(name, model, threshold,
                    auth_anomaly, baseline, keys, scaler), "total": len(auth_anomaly)},
            }
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = args.output_root / (stamp + "-" + args.context_policy + "-"
                                 + sha256(args.auth_frozen / "freeze.json")[:8])
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    status = "shadow_knn_ocsvm_auth_development_not_active"
    artifact = {"status": status, "schema_version": 2, "baseline": baseline,
                "keys": keys, "scaler": scaler, "models": models,
                "thresholds": thresholds, "references": references,
                "fit_auth_review_sha256": sha256(args.auth_frozen / "freeze.json")}
    model_path = output / "models.joblib"
    joblib.dump(artifact, model_path)
    summary = {
        "status": status,
        "human_auth_review": {"normal": len(auth_normal), "anomaly": len(auth_anomaly),
            "workbook_sha256": auth_freeze["source_workbook_sha256"],
            "reviewer_provenance_basis": "User attestation, not independently verified by software"},
        "base_reviewed_normal": len(base),
        "base_nonoverlap": len(base_independent),
        "fit": {"service_normal": len(service_fit), "auth_normal": len(auth_train)},
        "calibration": {"service_normal": len(service_calibration),
                        "auth_normal": len(auth_calibration)},
        "diagnostic": {"base_normal": len(base_diagnostic),
            "auth_normal_clean": len(auth_diagnostic),
            "auth_normal_contextual": len(contextual), "auth_anomaly": len(auth_anomaly)},
        "context_policy": args.context_policy,
        "contextual_normal_split": context_counts,
        "feature_count": len(keys), "train_only_scaler": True,
        "no_event_id_reuse": True, "hyperparameters_from_pilot": parameters,
        "threshold_rule": "95th percentile of Normal-only calibration scores; strict >",
        "thresholds": thresholds, "diagnostic_flags": diagnostics,
        "input_sha256": {"base_review_freeze": sha256(args.freeze),
            "auth_review_freeze": sha256(args.auth_frozen / "freeze.json"),
            "pilot_summary": sha256(args.pilot_summary),
            "active_model_at_training": sha256(args.active_model)},
        "candidate_model_sha256": sha256(model_path),
        "limitations": [
            "This is a developmental comparison, not an independent final test.",
            "Auth anomaly labels were inspected when designing the clean-Normal exclusion policy.",
            "A later untouched attack set is needed before deployment or final performance claims.",
            "The active detector remains unchanged.",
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
    parser.add_argument("--context-policy", choices=("exclude", "include"), default="exclude")
    parser.add_argument("--pilot-summary", type=Path, default=RUNTIME / "active/summary.json")
    parser.add_argument("--active-model", type=Path, default=RUNTIME / "active/models.joblib")
    parser.add_argument("--output-root", type=Path, default=RUNTIME / "learning/auth_review_candidates")
    print(json.dumps(train(parser.parse_args()), ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
