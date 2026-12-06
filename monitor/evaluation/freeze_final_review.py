"""Freeze an actual independent Human review of an S1–S5 candidate packet.

Blank or machine-filled candidate labels are not accepted. This tool validates
the review table; it does not decide or change any Human label.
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
from events import read_jsonl, write_jsonl  # noqa: E402


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def freeze(packet: Path, review_file: Path, output: Path) -> dict:
    manifest = json.loads((packet / "packet_manifest.json").read_text(encoding="utf-8"))
    if manifest["status"] != "candidate_only_pending_independent_human_review":
        raise ValueError("Expected an unreviewed campaign packet")
    for name, digest in manifest["source_sha256"].items():
        if sha256(packet / name) != digest:
            raise ValueError("Source packet changed: " + name)
    windows = read_jsonl(packet / "windows.jsonl")
    candidates = {row["window_id"]: row for row in
                  read_jsonl(packet / "candidate_labels.jsonl")}
    with review_file.open(encoding="utf-8-sig", newline="") as stream:
        reviewed = list(csv.DictReader(stream))
    ids = [window["window_id"] for window in windows]
    if (len(ids) != len(set(ids)) or len(ids) != len(reviewed)
            or len(candidates) != len(ids)
            or {row["window_id"] for row in reviewed} != set(ids)):
        raise ValueError("Human review must cover every unique candidate window once")
    by_id = {row["window_id"]: row for row in reviewed}
    labels = []
    for window in windows:
        row = by_id[window["window_id"]]
        if (row["host"] != window["host"]
                or row["window_start_utc"] != window["window_start"]
                or row["window_end_utc"] != window["window_end"]
                or int(row["event_count"]) != window["event_count"]):
            raise ValueError("Review source columns changed for " + window["window_id"])
        if (row["reviewed_label"] not in ("0", "1")
                or row["review_status"] != "reviewed_by_independent_member"
                or not row["reviewer"].strip() or not row["reason"].strip()):
            raise ValueError("Incomplete independent Human review for " + window["window_id"])
        labels.append({"window_id": window["window_id"],
                       "label": int(row["reviewed_label"]),
                       "review_status": row["review_status"],
                       "reviewer": row["reviewer"].strip(),
                       "reason": row["reason"].strip(),
                       "candidate_label": candidates[window["window_id"]]["label"],
                       "candidate_scenarios": candidates[window["window_id"]]["scenarios"]})
    if {row["label"] for row in labels} != {0, 1}:
        raise ValueError("Held-out test requires both Human-reviewed classes")
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    windows_out = output / "windows.jsonl"
    windows_out.write_bytes((packet / "windows.jsonl").read_bytes())
    write_jsonl(output / "labels.jsonl", labels)
    frozen = {"status": "independent_human_review_frozen",
              "campaign": manifest["campaign"], "windows": len(labels),
              "normal_windows": sum(row["label"] == 0 for row in labels),
              "anomaly_windows": sum(row["label"] == 1 for row in labels),
              "source_review_sha256": sha256(review_file),
              "packet_manifest_sha256": sha256(packet / "packet_manifest.json"),
              "sha256": {"windows.jsonl": sha256(windows_out),
                         "labels.jsonl": sha256(output / "labels.jsonl")}}
    (output / "freeze.json").write_text(
        json.dumps(frozen, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for path in output.iterdir():
        path.chmod(0o600)
    return frozen


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet", type=Path, required=True)
    parser.add_argument("--review", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(freeze(args.packet, args.review, args.output),
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
