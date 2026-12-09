"""Check or activate the locked Human-evaluated model with a rollback copy.

Activation only changes files under ~/tlcn/runtime/active. Restarting the
detector is a separate system-administration action.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path

from lock_candidate import verify

ROOT = Path(__file__).resolve().parents[1]
ACTIVE = ROOT / "runtime/active"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check(candidate: Path, frozen: Path, metrics_path: Path) -> dict:
    verified = verify(candidate, ROOT)
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    freeze = json.loads((frozen / "freeze.json").read_text(encoding="utf-8"))
    if (metrics.get("status") != "independent_human_window_test_scored"
            or metrics.get("acceptance_passed") is not True
            or metrics.get("candidate_decision") != "hard_voting_two_of_three"
            or metrics.get("window_count") != 23
            or freeze.get("status") != "independent_human_review_frozen"
            or freeze.get("windows") != 23
            or metrics.get("human_freeze_sha256") != sha256(frozen / "freeze.json")
            or metrics.get("model_lock_sha256") != sha256(candidate / "model_lock.json")
            or metrics["reports"]["focused_candidate"]["model_sha256"]
            != verified["candidate_sha256"]):
        raise ValueError("Locked model, Human freeze, and final score do not match")
    chosen = metrics["reports"]["focused_candidate"]["metrics"]["hard_voting"]
    if (chosen["recall"] < .8 or chosen["f1"] < .75
            or chosen["fpr"] is None or chosen["fpr"] > .05):
        raise ValueError("Candidate did not meet predeclared acceptance criteria")
    prior = ACTIVE / "models.joblib"
    if not prior.is_file():
        raise FileNotFoundError(prior)
    if sha256(prior) != verified["comparator_sha256"]:
        raise ValueError("Active model differs from pre-campaign comparator")
    return {
        "status": "ready_for_activation",
        "candidate_sha256": verified["candidate_sha256"],
        "previous_active_sha256": sha256(prior),
        "metrics_sha256": sha256(metrics_path),
        "human_freeze_sha256": sha256(frozen / "freeze.json"),
        "model_lock_sha256": sha256(candidate / "model_lock.json"),
        "decision_policy": "hard_voting_two_of_three",
        "test_windows": 23,
    }


def activate(candidate: Path, frozen: Path, metrics_path: Path) -> dict:
    ready = check(candidate, frozen, metrics_path)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = ACTIVE / "deployment_backups" / stamp
    backup.mkdir(parents=True, exist_ok=False)
    shutil.copy2(ACTIVE / "models.joblib", backup / "models.joblib")
    old_receipt = ACTIVE / "deployment.json"
    if old_receipt.exists():
        shutil.copy2(old_receipt, backup / "deployment.json")
    receipt = {
        "deployed_at_utc": datetime.now(timezone.utc).isoformat(),
        "model_sha256": ready["candidate_sha256"],
        "metrics_relative_path": str(metrics_path.resolve().relative_to(ROOT.resolve())),
        "metrics_sha256": ready["metrics_sha256"],
        "test_freeze_sha256": ready["human_freeze_sha256"],
        "model_lock_sha256": ready["model_lock_sha256"],
        "test_windows": ready["test_windows"],
        "label_policy": "independent_human_review",
        "decision_policy": ready["decision_policy"],
        "human_independent_review": True,
        "deployment_scope": "single_host_lab",
        "rollback_dir": str(backup),
    }
    model_temp = ACTIVE / f"models.joblib.{stamp}.tmp"
    receipt_temp = ACTIVE / f"deployment.json.{stamp}.tmp"
    try:
        shutil.copy2(candidate / "models.joblib", model_temp)
        if sha256(model_temp) != ready["candidate_sha256"]:
            raise ValueError("Staged model checksum mismatch")
        receipt_temp.write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + "\n",
                                encoding="utf-8")
        os.replace(model_temp, ACTIVE / "models.joblib")
        os.replace(receipt_temp, old_receipt)
        if sha256(ACTIVE / "models.joblib") != ready["candidate_sha256"]:
            raise ValueError("Activated model checksum mismatch")
    except Exception:
        shutil.copy2(backup / "models.joblib", ACTIVE / "models.joblib")
        if (backup / "deployment.json").exists():
            shutil.copy2(backup / "deployment.json", old_receipt)
        raise
    return {**ready, "status": "activated_restart_detector_to_load", "backup": str(backup)}


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("check", "activate"))
    p.add_argument("--candidate", type=Path, required=True)
    p.add_argument("--frozen", type=Path, required=True)
    p.add_argument("--metrics", type=Path, required=True)
    args = p.parse_args()
    result = check(args.candidate, args.frozen, args.metrics) if args.action == "check" else \
        activate(args.candidate, args.frozen, args.metrics)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
