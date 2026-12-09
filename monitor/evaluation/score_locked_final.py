"""Evaluate a prelocked candidate on a later independently reviewed campaign."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np

from lock_candidate import verify
from train_auth_review_shadow import event_ids

RUNTIME = Path(__file__).resolve().parents[1] / "runtime"
sys.path.insert(0, str(RUNTIME))
from events import read_jsonl  # noqa: E402
from models import metrics, predict  # noqa: E402


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def frozen(path: Path, *, final: bool = False) -> tuple[list[dict], list[dict], dict]:
    freeze = json.loads((path / "freeze.json").read_text(encoding="utf-8"))
    allowed = {"independent_human_review_frozen"} if final else {
        "independent_human_review_frozen", "independent_human_auth_review_frozen"}
    if freeze.get("status") not in allowed:
        raise ValueError("A frozen independent Human review is required")
    for name, expected in freeze["sha256"].items():
        if sha256(path / name) != expected:
            raise ValueError("Human packet checksum changed: " + name)
    windows = read_jsonl(path / "windows.jsonl")
    labels = read_jsonl(path / "labels.jsonl")
    if (len(windows) != len(labels)
            or [w["window_id"] for w in windows]
            != [row["window_id"] for row in labels]
            or any(row.get("review_status") != "reviewed_by_independent_member"
                   or row.get("label") not in (0, 1)
                   or not row.get("reviewer") or not row.get("reason")
                   for row in labels)):
        raise ValueError("Human labels are incomplete or out of order")
    return windows, labels, freeze


def score(args: argparse.Namespace) -> dict:
    lock = json.loads((args.candidate / "model_lock.json").read_text(encoding="utf-8"))
    verify(args.candidate, args.source_root)
    windows, labels, freeze = frozen(args.frozen, final=True)
    if freeze["packet_manifest_sha256"] != sha256(args.packet / "packet_manifest.json"):
        raise ValueError("Human packet does not match the campaign source")
    packet = json.loads((args.packet / "packet_manifest.json").read_text(encoding="utf-8"))
    if (packet.get("manifest_runs") != 50
            or packet.get("scenario_runs") != {name: 10 for name in ("S1", "S2", "S3", "S4", "S5")}
            or packet.get("all_runs_have_matching_log") is not True):
        raise ValueError("Expected 10 evidenced runs of every S1-S5 scenario")
    if not windows or {row["label"] for row in labels} != {0, 1}:
        raise ValueError("Final test needs reviewed Normal and anomalous windows")
    if (datetime.fromisoformat(packet["capture_start_utc"].replace("Z", "+00:00"))
            <= datetime.fromisoformat(lock["locked_at_utc"])):
        raise ValueError("Final campaign capture began before the model lock")
    current_ids = event_ids(windows)
    for historical in args.development_packets:
        earlier, _, _ = frozen(historical)
        if current_ids & event_ids(earlier):
            raise ValueError("Final test reuses development source events")
    y = np.asarray([row["label"] for row in labels], dtype=int)
    reports = {}
    for name, model_path in (("focused_candidate", args.candidate / "models.joblib"),
                             ("previous_active", args.candidate / "comparator_active.joblib")):
        artifact = joblib.load(model_path)
        predicted = predict(artifact, windows)
        methods = {}
        for method in artifact["models"]:
            methods[method] = metrics(
                y, [row["votes"][method] for row in predicted],
                [row["scores"][method] for row in predicted])
        methods["hard_voting"] = metrics(y, [row["hard_voting"] for row in predicted])
        methods["soft_voting"] = metrics(
            y, [row["soft_voting"] for row in predicted],
            [row["soft_score"] for row in predicted])
        reports[name] = {"model_sha256": sha256(model_path), "metrics": methods}
    chosen = reports["focused_candidate"]["metrics"]["hard_voting"]
    passed = (chosen["recall"] >= .8 and chosen["f1"] >= .75
              and chosen["fpr"] is not None and chosen["fpr"] <= .05)
    result = {
        "status": "independent_human_window_test_scored",
        "campaign": freeze["campaign"],
        "campaign_runs": packet["scenario_runs"],
        "window_count": len(windows),
        "human_labels": dict(Counter(str(int(value)) for value in y)),
        "distinct_event_ids": len(current_ids),
        "model_lock_sha256": sha256(args.candidate / "model_lock.json"),
        "human_freeze_sha256": sha256(args.frozen / "freeze.json"),
        "candidate_decision": "hard_voting_two_of_three",
        "acceptance_criteria": {"recall_min": .8, "f1_min": .75, "fpr_max": .05},
        "acceptance_passed": bool(passed),
        "reports": reports,
        "limitations": [
            "Window-level results are not 50 independent observations; sliding windows can overlap.",
            "Scenario labels in the machine candidate are not independently reviewed scenario-level truth.",
            "Review provenance depends on the user attestation; software checks only completeness and checksums.",
            "One lab campaign and one source host do not establish generalization to other hosts.",
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(result, output, ensure_ascii=False, indent=2)
        output.write("\n")
    return result


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--candidate", type=Path, required=True)
    p.add_argument("--packet", type=Path, required=True)
    p.add_argument("--frozen", type=Path, required=True)
    p.add_argument("--development-packets", type=Path, nargs="+", required=True)
    p.add_argument("--source-root", type=Path, default=RUNTIME.parent)
    p.add_argument("--output", type=Path, required=True)
    result = score(p.parse_args())
    print(json.dumps({"status": result["status"],
                      "acceptance_passed": result["acceptance_passed"],
                      "window_count": result["window_count"],
                      "candidate": result["reports"]["focused_candidate"]["metrics"]["hard_voting"],
                      "baseline": result["reports"]["previous_active"]["metrics"]["soft_voting"]},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
