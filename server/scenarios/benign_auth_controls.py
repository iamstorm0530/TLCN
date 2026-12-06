"""Generate bounded legitimate sudo-auth control candidates without changing state.

Each attempt invokes /usr/bin/true without a cached sudo credential. A password
request is an expected control signal, not a preapproved Normal label.
"""
from __future__ import annotations

import argparse
import json
import os
import pwd
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path


def utc() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def run(campaign: str, repeats: int, spacing: int) -> dict:
    if os.geteuid() == 0 or pwd.getpwuid(os.geteuid()).pw_name != "ubuntu":
        raise ValueError("Run as the unprivileged ubuntu account")
    if not campaign.replace("_", "").isalnum() or not 1 <= repeats <= 12:
        raise ValueError("Invalid campaign or repeat count")
    if not 60 <= spacing <= 120:
        raise ValueError("Spacing must separate 60-second windows")
    output = Path.home() / "tlcn/scenarios/control_results" / campaign
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    successful_controls = 0
    for index in range(1, repeats + 1):
        start = utc()
        result = subprocess.run(
            ["sudo", "-n", "/usr/bin/true"], capture_output=True,
            text=True, timeout=10, check=False)
        end = utc()
        expected = result.returncode != 0 and "password is required" in result.stderr.lower()
        record = {
            "run_id": f"{campaign}_{index:02d}", "campaign": campaign,
            "intended_role": "benign_auth_control_candidate",
            "review_status": "pending_human_review",
            "target_host": "ubuntu-server", "account": "ubuntu",
            "start_time_utc": start, "end_time_utc": end,
            "command": "sudo -n /usr/bin/true", "exit_code": result.returncode,
            "expected_password_required": expected,
            "note": "Read-only command. Human must inspect source logs and assign a label.",
        }
        (output / f"{record['run_id']}.json").write_text(
            json.dumps(record, indent=2) + "\n", encoding="utf-8")
        successful_controls += expected
        print(record["run_id"], expected, flush=True)
        if index < repeats:
            time.sleep(spacing)
    return {"campaign": campaign, "attempts": repeats,
            "expected_password_required": successful_controls,
            "manifest_dir": str(output)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign", required=True)
    parser.add_argument("--repeats", type=int, default=8)
    parser.add_argument("--spacing", type=int, default=65)
    args = parser.parse_args()
    print(json.dumps(run(args.campaign, args.repeats, args.spacing)))


if __name__ == "__main__":
    main()
