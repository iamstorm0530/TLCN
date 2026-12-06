"""Historical pilot sanity check for a frozen Normal shadow model.

Pilot labels are candidate labels and predate the Normal training data. This
probe must never be reported as an independent or final test.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib

RUNTIME = Path(__file__).resolve().parents[1] / "runtime"
sys.path.insert(0, str(RUNTIME))
from events import read_jsonl  # noqa: E402
from models import predict  # noqa: E402


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def confusion(labels: list[int], predictions: list[int]) -> dict:
    return {
        "tn": sum(y == 0 and p == 0 for y, p in zip(labels, predictions)),
        "fp": sum(y == 0 and p == 1 for y, p in zip(labels, predictions)),
        "fn": sum(y == 1 and p == 0 for y, p in zip(labels, predictions)),
        "tp": sum(y == 1 and p == 1 for y, p in zip(labels, predictions)),
    }


def probe(model_path: Path, pilot: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    windows_path = pilot / "windows.jsonl"
    labels_path = pilot / "labels.jsonl"
    all_windows = read_jsonl(windows_path)
    label_by_id = {row["window_id"]: row["label"] for row in read_jsonl(labels_path)}
    selected = [window for window in all_windows
                if label_by_id.get(window["window_id"]) in (0, 1)]
    if len(selected) != 24 or len({w["window_id"] for w in selected}) != 24:
        raise ValueError("Pilot review population changed")
    model = joblib.load(model_path)
    if model.get("status") != "shadow_candidate_not_active_pending_later_attack_test":
        raise ValueError("Expected an inactive shadow model")
    predictions = predict(model, selected)
    labels = [label_by_id[w["window_id"]] for w in selected]
    result = {
        "phase": "historical_pilot_probe_not_final_test",
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "pilot_candidate_normal_windows": labels.count(0),
        "pilot_candidate_attack_windows": labels.count(1),
        "hard_voting": confusion(labels, [row["hard_voting"] for row in predictions]),
        "soft_voting": confusion(labels, [row["soft_voting"] for row in predictions]),
        "sha256": {"candidate_model": sha256(model_path),
                   "pilot_windows": sha256(windows_path),
                   "pilot_labels": sha256(labels_path)},
        "limitations": [
            "Pilot labels are unreviewed candidate labels, not independent ground truth.",
            "Pilot windows predate the Normal training data.",
            "This probe cannot validate a final detector or justify deployment.",
        ],
    }
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                      encoding="utf-8")
    output.chmod(0o600)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--pilot", type=Path,
                        default=RUNTIME / "results/PILOT_20261025_FINAL")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(probe(args.model, args.pilot, args.output),
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
