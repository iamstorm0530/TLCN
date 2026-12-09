"""Compare score separation on reviewed development packets, without activation.

The old 44-window campaign is diagnostic only after it informed model work.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import joblib
import numpy as np

RUNTIME = Path(__file__).resolve().parents[1] / "runtime"
sys.path.insert(0, str(RUNTIME))
from events import read_jsonl  # noqa: E402
from models import matrix, metrics, scores, threshold  # noqa: E402


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def packet(path: Path) -> tuple[list[dict], np.ndarray]:
    freeze = json.loads((path / "freeze.json").read_text(encoding="utf-8"))
    if freeze["status"] not in (
        "independent_human_auth_review_frozen", "independent_human_review_frozen"
    ):
        raise ValueError("Packet is not independently reviewed")
    for name, digest in freeze["sha256"].items():
        if sha256(path / name) != digest:
            raise ValueError("Packet checksum mismatch: " + str(path / name))
    windows = read_jsonl(path / "windows.jsonl")
    labels = read_jsonl(path / "labels.jsonl")
    if (len(windows) != len(labels)
            or [w["window_id"] for w in windows] != [l["window_id"] for l in labels]
            or any(l["review_status"] != "reviewed_by_independent_member"
                   for l in labels)):
        raise ValueError("Incomplete review")
    return windows, np.asarray([l["label"] for l in labels], dtype=int)


def stats(values: np.ndarray) -> dict:
    return {"n": len(values), "min": float(np.min(values)),
            "median": float(np.median(values)), "max": float(np.max(values))}


def analyze(args: argparse.Namespace) -> dict:
    a, ya = packet(args.first)
    b, yb = packet(args.second)
    old, yo = packet(args.old_campaign)
    if set(yb) != {0} or set(ya) != {0, 1} or set(yo) != {0, 1}:
        raise ValueError("Unexpected label distribution")
    groups = (a, b, old)
    idsets = [{e["event_id"] for w in group for e in w["events"]}
              for group in groups]
    if any(idsets[i] & idsets[j] for i in range(3) for j in range(i + 1, 3)):
        raise ValueError("Development packets reuse source events")
    result = {"status": "development_score_analysis_not_final_test",
              "inputs": {"first": sha256(args.first / "freeze.json"),
                         "second": sha256(args.second / "freeze.json"),
                         "old_campaign": sha256(args.old_campaign / "freeze.json")},
              "models": {},
              "limitations": ["All three packets are development data here.",
                              "The old campaign was inspected during model design.",
                              "A new untouched campaign is required for final evaluation."]}
    for label, path in (("active", args.active), ("normal_5000_shadow", args.shadow)):
        artifact = joblib.load(path)
        merged = a + b + old
        x, _ = matrix(merged, artifact["baseline"], artifact["keys"])
        x = artifact["scaler"].transform(x)
        if not np.isfinite(x).all():
            raise ValueError("Nonfinite features")
        i, j = len(a), len(a) + len(b)
        model_result = {}
        for name, model in artifact["models"].items():
            s = scores(name, model, x)
            dev_s = s[:j]
            dev_y = np.r_[ya, yb]
            tuned, dev_metrics = threshold(dev_y, dev_s, cap=.05)
            current = float(artifact["thresholds"][name])
            model_result[name] = {
                "current_threshold": current,
                "development_threshold_at_5pct_cap": tuned,
                "score_ranges": {
                    "first_normal": stats(s[:i][ya == 0]),
                    "first_anomaly": stats(s[:i][ya == 1]),
                    "second_normal": stats(s[i:j]),
                    "old_normal": stats(s[j:][yo == 0]),
                    "old_anomaly": stats(s[j:][yo == 1]),
                },
                "at_current_threshold": {
                    "development": metrics(dev_y, dev_s > current),
                    "old_campaign": metrics(yo, s[j:] > current),
                },
                "at_development_threshold": {
                    "development": dev_metrics,
                    "old_campaign": metrics(yo, s[j:] > tuned),
                },
            }
        result["models"][label] = {"sha256": sha256(path), "methods": model_result}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--first", type=Path, required=True)
    p.add_argument("--second", type=Path, required=True)
    p.add_argument("--old-campaign", type=Path, required=True)
    p.add_argument("--active", type=Path, default=RUNTIME / "active/models.joblib")
    p.add_argument("--shadow", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    result = analyze(p.parse_args())
    print(json.dumps({"status": result["status"], "output": "written",
                      "models": {key: value["sha256"]
                                 for key, value in result["models"].items()}}, indent=2))


if __name__ == "__main__":
    main()
