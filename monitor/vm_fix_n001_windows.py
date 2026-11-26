"""Rebuild N001 window artifacts on the Monitoring Server.

Run without --apply to validate the proposed change. With --apply, preserve
the original files in a dated backup before replacing project artifacts.
"""

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path.home() / "tlcn"
NORMAL = ROOT / "data/dataset/normal"
SOURCE = ROOT / "src/windowing.py"
PARSED = NORMAL / "parsed/N001.jsonl"
WINDOWS = NORMAL / "windows/N001.jsonl"
FEATURES = NORMAL / "features/N001.jsonl"
FEATURE_SOURCE = ROOT / "src/feature_engineering.py"

OLD = """    start_time = first_time.replace(
    second=aligned_second,
    microsecond=0
)"""
NEW = """    start_time = first_time.replace(
        second=aligned_second,
        microsecond=0
    ) - timedelta(seconds=SLIDE_SIZE)"""


def read_jsonl(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def signature(window):
    return (
        window["window_start"],
        window["window_end"],
        tuple(event["event_id"] for event in window["events"]),
    )


def main():
    apply = sys.argv[1:] == ["--apply"]
    if sys.argv[1:] not in ([], ["--apply"]):
        raise SystemExit("Usage: python3 vm_fix_n001_windows.py [--apply]")

    original_code = SOURCE.read_text()
    if original_code.count(OLD) != 1:
        raise SystemExit("Expected window start code was not found exactly once")
    patched_code = original_code.replace(OLD, NEW)
    compile(patched_code, str(SOURCE), "exec")

    original_events = read_jsonl(PARSED)
    original_windows = read_jsonl(WINDOWS)
    original_features = read_jsonl(FEATURES)
    if (len(original_events), len(original_windows), len(original_features)) != (15, 11, 11):
        raise SystemExit("N001 input counts changed; inspect before applying")

    with tempfile.TemporaryDirectory(prefix="n001-window-fix-", dir=NORMAL) as tmp_name:
        tmp = Path(tmp_name)
        staged_source = tmp / "windowing.py"
        staged_windows = tmp / "N001.windows.jsonl"
        staged_features = tmp / "N001.features.jsonl"
        staged_source.write_text(patched_code)
        os.chmod(staged_source, stat.S_IMODE(SOURCE.stat().st_mode))

        subprocess.run(
            [sys.executable, str(staged_source), str(PARSED), str(staged_windows)],
            check=True,
        )
        subprocess.run(
            [sys.executable, str(FEATURE_SOURCE), str(staged_windows), str(staged_features)],
            check=True,
        )
        rebuilt_windows = read_jsonl(staged_windows)
        rebuilt_features = read_jsonl(staged_features)
        old_signatures = {signature(w) for w in original_windows}
        new_signatures = {signature(w) for w in rebuilt_windows}
        added = new_signatures - old_signatures
        removed = old_signatures - new_signatures
        if len(rebuilt_windows) != 12 or len(rebuilt_features) != 12:
            raise SystemExit("Rebuilt artifact counts are not 12/12")
        if len(added) != 1 or removed:
            raise SystemExit("Rebuild changed more than the missing first window")
        if rebuilt_windows[0]["window_start"] != "2026-09-22T08:05:00Z":
            raise SystemExit("First window start is unexpected")
        if rebuilt_windows[0]["event_count"] != 3:
            raise SystemExit("First window must contain three events")
        if any(f["window_start"] != w["window_start"] for f, w in zip(rebuilt_features, rebuilt_windows)):
            raise SystemExit("Features and windows are not aligned")

        report = {
            "parsed_events": len(original_events),
            "windows_before": len(original_windows),
            "windows_after": len(rebuilt_windows),
            "features_before": len(original_features),
            "features_after": len(rebuilt_features),
            "added_window": {
                "start": rebuilt_windows[0]["window_start"],
                "end": rebuilt_windows[0]["window_end"],
                "event_count": rebuilt_windows[0]["event_count"],
            },
            "old_sha256": {str(p.relative_to(ROOT)): sha256(p) for p in (SOURCE, WINDOWS, FEATURES)},
            "new_sha256": {
                str(dest.relative_to(ROOT)): sha256(stage)
                for dest, stage in (
                    (SOURCE, staged_source),
                    (WINDOWS, staged_windows),
                    (FEATURES, staged_features),
                )
            },
        }
        if not apply:
            print(json.dumps({"status": "validated_only", **report}, indent=2))
            return

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup = NORMAL / "backups" / f"N001-window-fix-{stamp}"
        backup.mkdir(parents=True, exist_ok=False)
        for src, name in ((SOURCE, "windowing.py"), (WINDOWS, "N001.windows.jsonl"), (FEATURES, "N001.features.jsonl")):
            shutil.copy2(src, backup / name)
        report["backup_dir"] = str(backup)
        report["applied_at_utc"] = datetime.now(timezone.utc).isoformat()
        (backup / "change-manifest.json").write_text(json.dumps(report, indent=2) + "\n")

        os.replace(staged_source, SOURCE)
        os.replace(staged_windows, WINDOWS)
        os.replace(staged_features, FEATURES)
        if [sha256(p) for p in (SOURCE, WINDOWS, FEATURES)] != [
            report["new_sha256"][str(p.relative_to(ROOT))] for p in (SOURCE, WINDOWS, FEATURES)
        ]:
            raise SystemExit("Post-apply hash check failed; recover from backup")
        print(json.dumps({"status": "applied_and_verified", **report}, indent=2))


if __name__ == "__main__":
    main()
