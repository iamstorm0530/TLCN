"""Export a small, checksum-verified per-window table for the report.

Run this script on Monitoring Server from ~/tlcn/evaluation. It does not change
the model, its lock, the Human labels, or the recorded evaluation.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path

import joblib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runtime"))
from models import predict  # noqa: E402

from lock_candidate import verify  # noqa: E402
from score_locked_heldout import frozen, sha256  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--frozen", type=Path, required=True)
    parser.add_argument("--metrics", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    verified = verify(args.candidate, ROOT)
    windows, labels, _ = frozen(args.frozen, final=True)
    report = json.loads(args.metrics.read_text(encoding="utf-8"))
    model_path = args.candidate / "models.joblib"
    if (
        report["model_lock_sha256"] != sha256(args.candidate / "model_lock.json")
        or report["human_freeze_sha256"] != sha256(args.frozen / "freeze.json")
        or report["reports"]["focused_candidate"]["model_sha256"] != sha256(model_path)
        or verified["candidate_sha256"] != sha256(model_path)
        or report["window_count"] != len(windows)
    ):
        raise ValueError("Source checksum or window count does not match the locked evaluation")

    predicted = predict(joblib.load(model_path), windows)
    counts = Counter()
    rows = []
    for window, label, item in zip(windows, labels, predicted, strict=True):
        if (window["window_id"] != item["window_id"]
                or window["window_id"] != label["window_id"]):
            raise ValueError("Window order mismatch")
        truth = int(label["label"])
        decision = int(item["hard_voting"])
        counts[(truth, decision)] += 1
        rows.append({
            "window_id": item["window_id"],
            "window_start_utc": item["window_start"],
            "window_end_utc": item["window_end"],
            "human_label": truth,
            "iforest_flag": int(item["votes"]["iforest"]),
            "knn_flag": int(item["votes"]["knn"]),
            "ocsvm_flag": int(item["votes"]["ocsvm"]),
            "hard_voting_prediction": decision,
            "soft_voting_prediction": int(item["soft_voting"]),
            "model_sha256": sha256(model_path),
        })

    expected = report["reports"]["focused_candidate"]["metrics"]["hard_voting"]
    actual = {
        "tp": counts[(1, 1)], "tn": counts[(0, 0)],
        "fp": counts[(0, 1)], "fn": counts[(1, 0)],
    }
    if any(actual[key] != expected[key] for key in actual):
        raise ValueError("Per-window predictions do not reproduce the frozen metrics")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(json.dumps({"rows": len(rows), "confusion": actual,
                      "output": str(args.output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
