"""Compare model flags on an unreviewed campaign packet for review triage only."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

import joblib

RUNTIME = Path(__file__).resolve().parents[1] / "runtime"
sys.path.insert(0, str(RUNTIME))
from events import read_jsonl, write_jsonl  # noqa: E402
from models import predict  # noqa: E402


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def probe(packet: Path, active: Path, shadow: Path) -> dict:
    manifest = json.loads((packet / "packet_manifest.json").read_text(encoding="utf-8"))
    if manifest["status"] != "candidate_only_pending_independent_human_review":
        raise ValueError("Expected an unreviewed campaign packet")
    for name, digest in manifest["source_sha256"].items():
        if sha256(packet / name) != digest:
            raise ValueError("Campaign packet checksum mismatch: " + name)
    windows = read_jsonl(packet / "windows.jsonl")
    labels = {row["window_id"]: row for row in read_jsonl(packet / "candidate_labels.jsonl")}
    if len(windows) != len(labels) or {w["window_id"] for w in windows} != set(labels):
        raise ValueError("Candidate window IDs differ")
    results = {"status": "unreviewed_candidate_preview_not_final_metrics",
               "candidate_windows": len(windows), "models": {},
               "limitations": ["Candidate labels are not Human ground truth.",
                               "No precision, recall or F1 is calculated.",
                               "Overlapping windows are not independent runs."]}
    details = []
    for name, path in (("active_pilot", active), ("shadow_normal_5000", shadow)):
        model = joblib.load(path)
        predictions = predict(model, windows)
        grouped = Counter()
        for row in predictions:
            candidate = labels[row["window_id"]]
            key = str(candidate["label"])
            grouped[(key, "windows")] += 1
            for method in ("hard_voting", "soft_voting"):
                grouped[(key, method + "_flags")] += row[method]
            details.append({"window_id": row["window_id"], "model": name,
                            "candidate_label": candidate["label"],
                            "candidate_scenarios": candidate["scenarios"],
                            "hard_voting": row["hard_voting"],
                            "soft_voting": row["soft_voting"]})
        results["models"][name] = {
            "model_sha256": sha256(path),
            "candidate_normal": {kind: grouped[("0", kind)] for kind in
                                 ("windows", "hard_voting_flags", "soft_voting_flags")},
            "candidate_attack": {kind: grouped[("1", kind)] for kind in
                                 ("windows", "hard_voting_flags", "soft_voting_flags")},
        }
    (packet / "model_preview.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write_jsonl(packet / "model_preview_windows.jsonl", details)
    for name in ("model_preview.json", "model_preview_windows.jsonl"):
        (packet / name).chmod(0o600)
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet", type=Path, required=True)
    parser.add_argument("--active", type=Path, default=RUNTIME / "active/models.joblib")
    parser.add_argument("--shadow", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(probe(args.packet, args.active, args.shadow),
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
