"""Match benign-control manifests to captured sudo logs without assigning labels."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import timedelta
from pathlib import Path

RUNTIME = Path(__file__).resolve().parents[1] / "runtime"
sys.path.insert(0, str(RUNTIME))
from events import dt, read_jsonl  # noqa: E402


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(packet: Path, manifests: Path, output: Path) -> dict:
    report = json.loads((packet / "packet_manifest.json").read_text(encoding="utf-8"))
    if report["status"] != "candidate_only_pending_independent_human_review":
        raise ValueError("Expected an unreviewed candidate packet")
    if sha256(packet / "windows.jsonl") != report["source_sha256"]["windows.jsonl"]:
        raise ValueError("Candidate source checksum mismatch")
    windows = read_jsonl(packet / "windows.jsonl")
    paths = sorted(manifests.glob("*.json"))
    if not paths:
        raise ValueError("No control manifests")
    records = [json.loads(path.read_text(encoding="utf-8")) for path in paths]
    if any(record.get("intended_role") != "benign_auth_control_candidate"
           or record.get("review_status") != "pending_human_review"
           for record in records):
        raise ValueError("Unexpected control manifest status")
    coverage = []
    for record in records:
        start = dt(record["start_time_utc"]) - timedelta(seconds=5)
        end = dt(record["end_time_utc"]) + timedelta(seconds=5)
        matches = {event["event_id"]: window["window_id"]
                   for window in windows for event in window["events"]
                   if (event["source_type"] == "sudo"
                       and event["outcome"] == "failure"
                       and event.get("user") == record["account"]
                       and start <= dt(event["event_time"]) <= end)}
        coverage.append({"run_id": record["run_id"],
                         "expected_password_required": record["expected_password_required"],
                         "matching_source_events": len(matches),
                         "candidate_window_ids": sorted(set(matches.values())),
                         "captured": bool(matches)})
    result = {"status": "control_log_coverage_not_human_label",
              "manifest_runs": len(records),
              "captured_runs": sum(item["captured"] for item in coverage),
              "coverage": coverage,
              "source_sha256": {"packet_manifest": sha256(packet / "packet_manifest.json"),
                                "control_manifest_files": {path.name: sha256(path) for path in paths}},
              "note": "Control intent and matching log do not establish a Human Normal label."}
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet", type=Path, required=True)
    parser.add_argument("--manifests", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(verify(args.packet, args.manifests, args.output), ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
