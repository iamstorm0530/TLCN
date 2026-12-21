"""Prepare a label-free third-review template and score genuine double review."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def cohen_kappa(first: list[int], second: list[int]) -> tuple[float, float, float | None]:
    if not first or len(first) != len(second) or set(first + second) - {0, 1}:
        raise ValueError("Two aligned, nonempty binary label lists are required")
    n = len(first)
    observed = sum(a == b for a, b in zip(first, second)) / n
    a1, b1 = sum(first) / n, sum(second) / n
    expected = a1 * b1 + (1 - a1) * (1 - b1)
    return observed, expected, ((observed - expected) / (1 - expected)
                                if expected < 1 else None)


def prepare(packet: Path, output: Path) -> dict:
    manifest = json.loads((packet / "packet_manifest.json").read_text(encoding="utf-8"))
    if manifest["status"] != "candidate_only_pending_independent_human_review":
        raise ValueError("Expected the original, unreviewed campaign packet")
    if sha256(packet / "windows.jsonl") != manifest["source_sha256"]["windows.jsonl"]:
        raise ValueError("Campaign windows differ from their source checksum")
    windows = read_jsonl(packet / "windows.jsonl")
    ids = [item["window_id"] for item in windows]
    if len(ids) != len(set(ids)) or len(ids) != manifest["candidate_windows"]:
        raise ValueError("Campaign window IDs are incomplete or duplicated")
    fields = ("window_id", "host", "window_start_utc", "window_end_utc",
              "event_count", "reviewer", "reviewed_label", "reason")
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for window in windows:
            writer.writerow({"window_id": window["window_id"], "host": window["host"],
                             "window_start_utc": window["window_start"],
                             "window_end_utc": window["window_end"],
                             "event_count": window["event_count"]})
    output.chmod(0o600)
    return {"rows": len(windows), "campaign": manifest["campaign"],
            "source_windows_sha256": manifest["source_sha256"]["windows.jsonl"],
            "template_sha256": sha256(output), "output": str(output),
            "note": "The template contains no model prediction, candidate label, or prior Human label."}


def score(frozen: Path, third_review: Path, output: Path) -> dict:
    receipt = json.loads((frozen / "freeze.json").read_text(encoding="utf-8"))
    if receipt["status"] != "independent_human_review_frozen":
        raise ValueError("Original Human labels are not frozen")
    for name, digest in receipt["sha256"].items():
        if sha256(frozen / name) != digest:
            raise ValueError("Original Human packet checksum changed: " + name)
    original = read_jsonl(frozen / "labels.jsonl")
    with third_review.open(encoding="utf-8-sig", newline="") as stream:
        reviewed = list(csv.DictReader(stream))
    original_by_id = {row["window_id"]: row for row in original}
    third_by_id = {row["window_id"]: row for row in reviewed}
    if (len(original_by_id) != len(original) or len(third_by_id) != len(reviewed)
            or set(original_by_id) != set(third_by_id)):
        raise ValueError("Third review must cover every original window exactly once")
    reviewers = {row["reviewer"].strip() for row in reviewed}
    original_reviewers = {row["reviewer"].strip() for row in original}
    if len(reviewers) != 1 or not next(iter(reviewers)) or reviewers & original_reviewers:
        raise ValueError("One distinct third reviewer must adjudicate every window")
    first, second = [], []
    for window_id, prior in original_by_id.items():
        row = third_by_id[window_id]
        if row["reviewed_label"] not in ("0", "1") or not row["reason"].strip():
            raise ValueError("Missing third-party label or reason for " + window_id)
        first.append(int(prior["label"]))
        second.append(int(row["reviewed_label"]))
    observed, expected, kappa = cohen_kappa(first, second)
    pairs = Counter(zip(first, second))
    result = {"status": "third_review_scored",
              "windows": len(first),
              "first_review_counts": {"normal": first.count(0), "anomaly": first.count(1)},
              "third_review_counts": {"normal": second.count(0), "anomaly": second.count(1)},
              "agreement_table": {"original_0_third_0": pairs[(0, 0)],
                                  "original_0_third_1": pairs[(0, 1)],
                                  "original_1_third_0": pairs[(1, 0)],
                                  "original_1_third_1": pairs[(1, 1)]},
              "observed_agreement": observed,
              "chance_agreement": expected,
              "cohens_kappa": kappa,
              "original_freeze_sha256": sha256(frozen / "freeze.json"),
              "third_review_sha256": sha256(third_review),
              "limitation": "Software verifies label completeness, reviewer separation and checksum; it cannot prove the reviewer was blind."}
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    output.chmod(0o600)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("prepare", help="Create a label-free CSV for a third reviewer")
    p.add_argument("--packet", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p = sub.add_parser("score", help="Score a completed third review against frozen labels")
    p.add_argument("--frozen", type=Path, required=True)
    p.add_argument("--third-review", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = (prepare(args.packet, args.output) if args.action == "prepare"
              else score(args.frozen, args.third_review, args.output))
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
