"""Freeze an independently attested Human review of an auth candidate packet.

This validates and copies labels; it never infers or edits a Human decision.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path

RUNTIME = Path(__file__).resolve().parents[1] / "runtime"
sys.path.insert(0, str(RUNTIME))
from events import read_jsonl  # noqa: E402


SOURCE_FIELDS = (
    "window_id", "window_start_utc", "window_end_utc", "host",
    "event_count", "event_ids_sha256", "ssh_events", "sudo_events",
    "failed_auth", "successful_auth",
)
REVIEW_FIELDS = SOURCE_FIELDS + ("human_label", "reviewer", "human_reason")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_csv(path: Path) -> list[dict]:
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if tuple(reader.fieldnames or ()) != REVIEW_FIELDS:
            raise ValueError("Review CSV fields differ from frozen template")
        return list(reader)


def freeze(packet: Path, review_csv: Path, attestation_path: Path,
           output: Path) -> dict:
    manifest_path = packet / "packet_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest["status"] != "candidate_only_pending_independent_human_review":
        raise ValueError("Expected a candidate-only packet")
    for name, expected in manifest["source_sha256"].items():
        if sha256(packet / name) != expected:
            raise ValueError("Source packet checksum mismatch: " + name)
    attestation = json.loads(attestation_path.read_text(encoding="utf-8"))
    if (attestation.get("independent_human_review_confirmed") is not True
            or attestation.get("reviewer_assignments_confirmed") is not True
            or not attestation.get("source_workbook_sha256")
            or attestation.get("review_csv_sha256") != sha256(review_csv)):
        raise ValueError("Explicit Human review and reviewer attestation are required")
    originals = read_csv(packet / "review_template.csv")
    reviewed = read_csv(review_csv)
    windows = read_jsonl(packet / "windows.jsonl")
    ids = [window["window_id"] for window in windows]
    if (len(ids) != len(set(ids)) or len(originals) != len(ids)
            or len(reviewed) != len(ids)
            or [row["window_id"] for row in originals] != ids
            or [row["window_id"] for row in reviewed] != ids):
        raise ValueError("Review rows must match every source window in order")
    labels = []
    for source, row, window in zip(originals, reviewed, windows):
        if any(row[field] != source[field] for field in SOURCE_FIELDS):
            raise ValueError("Source field changed for " + window["window_id"])
        event_hash = hashlib.sha256("\n".join(sorted(
            event["event_id"] for event in window["events"])).encode()).hexdigest()
        if event_hash != row["event_ids_sha256"]:
            raise ValueError("Event IDs changed for " + window["window_id"])
        if (row["human_label"] not in ("0", "1")
                or not row["reviewer"].strip()
                or not row["human_reason"].strip()):
            raise ValueError("Incomplete Human review for " + window["window_id"])
        labels.append({
            "window_id": window["window_id"], "label": int(row["human_label"]),
            "review_status": "reviewed_by_independent_member",
            "reviewer": row["reviewer"].strip(),
            "reason": row["human_reason"].strip(),
        })
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    (output / "windows.jsonl").write_bytes((packet / "windows.jsonl").read_bytes())
    with (output / "labels.jsonl").open("w", encoding="utf-8", newline="\n") as stream:
        for label in labels:
            stream.write(json.dumps(label, ensure_ascii=False) + "\n")
    result = {
        "status": "independent_human_auth_review_frozen",
        "windows": len(labels),
        "normal_windows": sum(row["label"] == 0 for row in labels),
        "anomaly_windows": sum(row["label"] == 1 for row in labels),
        "source_workbook_sha256": attestation["source_workbook_sha256"],
        "review_csv_sha256": sha256(review_csv),
        "attestation_sha256": sha256(attestation_path),
        "attestation_basis": attestation.get("basis", ""),
        "packet_manifest_sha256": sha256(manifest_path),
        "sha256": {name: sha256(output / name)
                   for name in ("windows.jsonl", "labels.jsonl")},
        "limitation": "Reviewer provenance rests on the user's attestation; this tool does not verify identity.",
    }
    (output / "freeze.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for path in output.iterdir():
        path.chmod(0o600)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet", type=Path, required=True)
    parser.add_argument("--review", type=Path, required=True)
    parser.add_argument("--attestation", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(freeze(args.packet, args.review, args.attestation, args.output),
                     ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
