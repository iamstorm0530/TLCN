"""Verify that pilot candidate labels cannot be scored as final test labels."""
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1] / "runtime"
pilot = root / "results" / "PILOT_20261025_FINAL"
with tempfile.TemporaryDirectory(prefix="tlcn-final-gate-") as temp_name:
    temp = Path(temp_name)
    windows = pilot / "windows.jsonl"
    labels = pilot / "labels.jsonl"
    freeze = temp / "freeze.json"
    freeze.write_text(json.dumps({"sha256": {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (windows, labels)
    }}), encoding="utf-8")
    output = temp / "MUST_NOT_EXIST"
    command = [sys.executable, str(root / "evaluate.py"),
               "--model", str(root / "active" / "models.joblib"),
               "--windows", str(windows), "--labels", str(labels),
               "--freeze", str(freeze), "--output", str(output)]
    result = subprocess.run(command, text=True, capture_output=True)
    passed = (result.returncode != 0
              and "Independent review is required" in result.stderr + result.stdout
              and not output.exists())
    print(json.dumps({"gate": "pilot_not_final", "passed": passed,
                      "exit_code": result.returncode,
                      "reason": (result.stderr + result.stdout).strip()}, indent=2))
    if not passed:
        raise SystemExit(1)
