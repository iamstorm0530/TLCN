"""Lock a shadow model and its comparator before a fresh Human-labeled test.

The lock is an integrity manifest. It does not activate either model.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def lock(candidate: Path, active: Path, source: Path) -> dict:
    manifest_path = candidate / "model_lock.json"
    if manifest_path.exists():
        raise FileExistsError("Candidate already locked: " + str(manifest_path))
    summary_path = candidate / "summary.json"
    model_path = candidate / "models.joblib"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    if (summary.get("status") != "focused_shadow_locked_for_new_campaign"
            or summary.get("model_sha256") != sha256(model_path)):
        raise ValueError("Candidate summary/model mismatch")
    comparator = candidate / "comparator_active.joblib"
    if comparator.exists():
        raise FileExistsError("Comparator already exists")
    with comparator.open("xb") as output, active.open("rb") as input_file:
        shutil.copyfileobj(input_file, output)
    comparator.chmod(0o600)
    files = {
        "models.joblib": sha256(model_path),
        "summary.json": sha256(summary_path),
        "comparator_active.joblib": sha256(comparator),
        "models.py": sha256(source / "runtime/models.py"),
        "train_focused_shadow.py": sha256(source / "evaluation/train_focused_shadow.py"),
    }
    result = {
        "status": "locked_before_new_campaign_no_final_test_yet",
        "locked_at_utc": datetime.now(timezone.utc).isoformat(),
        "selection": "hard_voting_two_of_three",
        "comparison": "previous_active_soft_voting",
        "feature_names": summary["focused_features"],
        "candidate_sha256": files["models.joblib"],
        "comparator_sha256": files["comparator_active.joblib"],
        "development_inputs_sha256": summary["input_sha256"],
        "files_sha256": files,
        "final_test": "pending_new_campaign_and_independent_human_labels",
    }
    with manifest_path.open("x", encoding="utf-8") as output:
        json.dump(result, output, ensure_ascii=False, indent=2)
        output.write("\n")
    manifest_path.chmod(0o600)
    return result


def verify(candidate: Path, source: Path) -> dict:
    manifest = json.loads((candidate / "model_lock.json").read_text(encoding="utf-8"))
    if manifest.get("status") != "locked_before_new_campaign_no_final_test_yet":
        raise ValueError("Invalid lock status")
    for name, expected in manifest["files_sha256"].items():
        path = source / name if name in ("models.py", "train_focused_shadow.py") else candidate / name
        if name == "models.py":
            path = source / "runtime/models.py"
        elif name == "train_focused_shadow.py":
            path = source / "evaluation/train_focused_shadow.py"
        if sha256(path) != expected:
            raise ValueError("Locked file changed: " + str(path))
    return {"status": "verified", "candidate_sha256": manifest["candidate_sha256"],
            "comparator_sha256": manifest["comparator_sha256"],
            "selection": manifest["selection"]}


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("lock", "verify"))
    p.add_argument("--candidate", type=Path, required=True)
    p.add_argument("--active", type=Path)
    p.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    args = p.parse_args()
    if args.action == "lock":
        if args.active is None:
            p.error("--active is required for lock")
        result = lock(args.candidate, args.active, args.source)
    else:
        result = verify(args.candidate, args.source)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
