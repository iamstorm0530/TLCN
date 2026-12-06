#!/usr/bin/env python3
"""Rename active TLCN project directories without changing detection behavior.

Run on each lab VM with --role monitor, server, or attacker. The monitor role
requires root because its systemd units contain absolute project paths.
Historical result files and model artifacts are moved intact. The deployment
receipt's metrics path is updated after its referenced file hash is verified.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


ROOTS = {
    "monitor": Path("/home/monitor/tlcn"),
    "server": Path("/home/ubuntu/tlcn"),
    "attacker": Path("/home/kali/tlcn"),
}
MONITOR_UNITS = (
    "tlcn-loki.service",
    "tlcn-grafana.service",
    "tlcn-detector.service",
    "alert-notifier.service",
)
SKIP_DIRS = {
    "active", "live", "results", "learning", "vendor", "backups",
    "backup_source", "review_packets", "spool", "__pycache__", "data",
}
TEXT_SUFFIXES = {".py", ".sh", ".md", ".service", ".yaml", ".yml", ".ini"}


def command(*args: str, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(args, check=True, text=True, **kwargs)


def change_text(path: Path, replacements: tuple[tuple[str, str], ...]) -> bool:
    original = path.read_text(encoding="utf-8")
    changed = original
    for old, new in replacements:
        changed = changed.replace(old, new)
    if changed == original:
        return False
    path.write_text(changed, encoding="utf-8")
    return True


def change_code(directory: Path, replacements: tuple[tuple[str, str], ...]) -> list[Path]:
    changed = []
    for base, dirs, files in os.walk(directory):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS and not name.startswith("FINAL") and not name.startswith("NORMAL")]
        for name in files:
            path = Path(base) / name
            if path.suffix not in TEXT_SUFFIXES or ".before" in name or ".bak" in name:
                continue
            if change_text(path, replacements):
                changed.append(path)
    return changed


def pair(root: Path, old_name: str, new_name: str) -> tuple[Path, Path]:
    old, new = root / old_name, root / new_name
    if not old.is_dir() or new.exists():
        raise RuntimeError(f"Expected old directory and absent target: {old} -> {new}")
    if old.resolve().parent != root.resolve() or new.parent.resolve() != root.resolve():
        raise RuntimeError("Directory is outside the project root")
    return old, new


def ai_listener_pid() -> int | None:
    listing = command("ss", "-ltnp", stdout=subprocess.PIPE).stdout
    for line in listing.splitlines():
        if "127.0.0.1:8765" not in line:
            continue
        match = re.search(r"pid=(\d+)", line)
        if not match:
            continue
        pid = int(match.group(1))
        cmdline = (Path("/proc") / str(pid) / "cmdline").read_bytes()
        if b"ai_assistant.py" not in cmdline:
            raise RuntimeError("Port 8765 belongs to an unexpected process")
        return pid
    return None


def start_ai(runtime: Path) -> None:
    if ai_listener_pid() is not None:
        return
    command(
        "runuser", "-u", "monitor", "--", "sh", "-c",
        f"cd {runtime} && nohup /usr/bin/python3 ai_assistant.py >> ai_assistant.out 2>&1 < /dev/null &",
    )
    time.sleep(2)
    if ai_listener_pid() is None:
        raise RuntimeError("AI assistant did not listen on 127.0.0.1:8765")


def migrate_monitor(root: Path) -> None:
    if os.geteuid() != 0:
        raise RuntimeError("Monitor migration requires sudo because four systemd units must change")
    old_runtime, runtime = pair(root, "week10", "runtime")
    old_eval, evaluation = pair(root, "week11_15", "evaluation")
    old_sample, sample = pair(root / "data/sample", "week1", "baseline")

    unit_dir = Path("/etc/systemd/system")
    units = [unit_dir / name for name in MONITOR_UNITS]
    for unit in units:
        if not unit.is_file() or "/home/monitor/tlcn/week10" not in unit.read_text():
            raise RuntimeError(f"Unexpected systemd unit: {unit}")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = root / "path_migration_backup" / stamp
    backup.mkdir(parents=True, mode=0o700)
    backup.chmod(0o700)
    for unit in units:
        shutil.copy2(unit, backup / unit.name)
    shutil.copy2(old_runtime / "grafana/grafana.ini", backup / "grafana.ini")
    shutil.copy2(old_runtime / "loki/loki.yaml", backup / "loki.yaml")
    shutil.copy2(old_runtime / "grafana/provisioning/dashboards/tlcn.yaml", backup / "tlcn.yaml")
    receipt_path = old_runtime / "active/deployment.json"
    receipt_before = receipt_path.read_bytes() if receipt_path.is_file() else None
    if receipt_before is not None:
        (backup / "deployment.json").write_bytes(receipt_before)
    cron = subprocess.run(["crontab", "-u", "monitor", "-l"], text=True, capture_output=True)
    if cron.returncode not in (0, 1):
        raise RuntimeError("Could not read monitor crontab")
    (backup / "crontab.txt").write_text(cron.stdout, encoding="utf-8")
    for path in backup.iterdir():
        path.chmod(0o600)

    replacements = (
        ("/home/monitor/tlcn/week10", "/home/monitor/tlcn/runtime"),
        ("~/tlcn/week10", "~/tlcn/runtime"),
        ("tlcn/week10/vendor", "tlcn/runtime/vendor"),
        ("tlcn/week10", "tlcn/runtime"),
        ("/var/backups/tlcn-week10", "/var/backups/tlcn-runtime"),
        (' / "week10"', ' / "runtime"'),
        ("/home/monitor/tlcn/week11_15", "/home/monitor/tlcn/evaluation"),
        (' / "week11_15"', ' / "evaluation"'),
        ("from week11_15", "from evaluation"),
    )
    moved = []
    ai_was_running = False
    try:
        print("Stopping four project services", flush=True)
        command("systemctl", "stop", *MONITOR_UNITS)
        pid = ai_listener_pid()
        ai_was_running = pid is not None
        if pid is not None:
            os.kill(pid, signal.SIGTERM)
            time.sleep(1)
        for old, new in ((old_runtime, runtime), (old_eval, evaluation), (old_sample, sample)):
            old.rename(new)
            moved.append((old, new))
        changed = change_code(runtime, replacements) + change_code(evaluation, replacements)
        if receipt_before is not None:
            receipt = json.loads(receipt_before)
            old_metrics = receipt.get("metrics_relative_path", "")
            if old_metrics.startswith("week11_15/"):
                new_metrics = "evaluation/" + old_metrics.removeprefix("week11_15/")
                metrics_path = (root / new_metrics).resolve()
                if root.resolve() not in metrics_path.parents or not metrics_path.is_file():
                    raise RuntimeError("Deployment metrics missing after path migration")
                if hashlib.sha256(metrics_path.read_bytes()).hexdigest() != receipt.get("metrics_sha256"):
                    raise RuntimeError("Deployment metrics hash changed after path migration")
                receipt["metrics_relative_path"] = new_metrics
                (runtime / "active/deployment.json").write_text(
                    json.dumps(receipt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
                )
        for unit in units:
            change_text(unit, replacements)
        if cron.stdout:
            command("crontab", "-u", "monitor", "-", input=cron.stdout.replace("/home/monitor/tlcn/week10", "/home/monitor/tlcn/runtime"))
        command("systemctl", "daemon-reload")
        command("systemctl", "start", *MONITOR_UNITS)
        for unit in MONITOR_UNITS:
            command("systemctl", "is-active", "--quiet", unit)
        if ai_was_running:
            start_ai(runtime)
        print(f"Monitor migration complete. Backup: {backup}")
        print(f"Updated {len(changed)} project text files and {len(units)} systemd units")
    except Exception:
        print("Migration failed. Restoring original paths and configurations", file=sys.stderr)
        subprocess.run(["systemctl", "stop", *MONITOR_UNITS], check=False)
        pid = ai_listener_pid()
        if pid is not None:
            os.kill(pid, signal.SIGTERM)
            time.sleep(1)
        for old, new in reversed(moved):
            if new.exists() and not old.exists():
                if new in (runtime, evaluation):
                    change_code(new, tuple((updated, previous) for previous, updated in replacements))
                new.rename(old)
        for unit in units:
            shutil.copy2(backup / unit.name, unit)
        if old_runtime.exists():
            if receipt_before is not None:
                (old_runtime / "active/deployment.json").write_bytes(receipt_before)
            shutil.copy2(backup / "grafana.ini", old_runtime / "grafana/grafana.ini")
            shutil.copy2(backup / "loki.yaml", old_runtime / "loki/loki.yaml")
            shutil.copy2(backup / "tlcn.yaml", old_runtime / "grafana/provisioning/dashboards/tlcn.yaml")
        if cron.stdout:
            subprocess.run(["crontab", "-u", "monitor", "-"], input=cron.stdout, text=True, check=False)
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        subprocess.run(["systemctl", "start", *MONITOR_UNITS], check=False)
        if ai_was_running and old_runtime.exists():
            start_ai(old_runtime)
        raise


def migrate_scenarios(root: Path, role: str) -> None:
    old, new = pair(root, "week10", "scenarios")
    replacement = (
        f"/home/{'ubuntu' if role == 'server' else 'kali'}/tlcn/week10",
        f"/home/{'ubuntu' if role == 'server' else 'kali'}/tlcn/scenarios",
    )
    replacements = (replacement, ("tlcn/week10/results", "tlcn/scenarios/results"))
    old.rename(new)
    try:
        changed = change_code(new, replacements)
    except Exception:
        change_code(new, tuple((updated, previous) for previous, updated in replacements))
        new.rename(old)
        raise
    print(f"{role} migration complete: {new}. Updated {len(changed)} text files")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--role", choices=ROOTS, required=True)
    args = parser.parse_args()
    root = ROOTS[args.role]
    if not root.is_dir():
        raise SystemExit(f"Missing project root: {root}")
    if args.role == "monitor":
        migrate_monitor(root)
    else:
        migrate_scenarios(root, args.role)
