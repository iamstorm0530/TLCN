"""Create a read-only evidence packet for independent pilot label review."""
import argparse
import csv
import hashlib
import json
from pathlib import Path


def read_jsonl(path):
    with path.open(encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--campaign", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    campaign = args.campaign.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)

    windows_file = campaign / "windows.jsonl"
    labels_file = campaign / "labels.jsonl"
    review_file = campaign / "review.csv"
    windows = read_jsonl(windows_file)
    labels = {row["window_id"]: row for row in read_jsonl(labels_file)}
    with review_file.open(newline="", encoding="utf-8") as stream:
        review_rows = list(csv.DictReader(stream))
    if len(windows) != len(labels) or len(windows) != len(review_rows):
        raise SystemExit("Window, label and review row counts differ")
    if set(labels) != {row["window_id"] for row in windows}:
        raise SystemExit("Window and candidate label IDs differ")

    packet = output / "review_packet.jsonl"
    with packet.open("x", encoding="utf-8") as stream:
        for window in windows:
            candidate = labels[window["window_id"]]
            events = []
            for event in window["events"]:
                events.append({key: event.get(key) for key in (
                    "event_id", "event_time", "host", "process", "event_type",
                    "outcome", "user", "src_ip", "service", "raw_message"
                )})
            item = {
                "window_id": window["window_id"],
                "window_start": window["window_start"],
                "window_end": window["window_end"],
                "host": window["host"],
                "event_count": window["event_count"],
                "candidate_label": candidate["label"],
                "candidate_scenarios": candidate.get("scenarios", []),
                "candidate_attack_ids": candidate.get("attack_ids", []),
                "source_events": events,
            }
            stream.write(json.dumps(item, ensure_ascii=False) + "\n")

    with (output / "review_template.csv").open("x", newline="", encoding="utf-8") as stream:
        columns = ["window_id", "reviewer", "reviewed_label", "reason", "reviewed_at_utc"]
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        for row in review_rows:
            writer.writerow({"window_id": row["window_id"]})

    manifest = {
        "purpose": "Evidence for independent review; no labels are approved by this packet",
        "campaign": campaign.name,
        "windows": len(windows),
        "source_sha256": {name: sha256(campaign / name) for name in (
            "windows.jsonl", "labels.jsonl", "review.csv"
        )},
        "packet_sha256": sha256(packet),
    }
    (output / "packet_manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(json.dumps(manifest, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
