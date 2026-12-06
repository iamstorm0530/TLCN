#!/usr/bin/env python3
"""Render one pilot window and its campaign evidence as Markdown tables.

This program is read-only. A manifest time overlap is context for human review,
not an automatically approved ground-truth label.
"""

import argparse
import json
from datetime import datetime
from pathlib import Path


BASE = Path(__file__).resolve().parent
PACKET = BASE / "review_packet_PILOT_20261025_FINAL_20261126" / "review_packet.jsonl"
MANIFEST = BASE.parent / "runtime" / "results" / "PILOT_20261025_FINAL" / "manifest.jsonl"


def read_jsonl(path):
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if line.strip():
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{path}:{line_number}: {exc}") from exc


def timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def text(value, limit=None):
    if value is None:
        return ""
    if isinstance(value, list):
        value = ", ".join(map(str, value))
    value = " ".join(str(value).split()).replace("|", "\\|")
    if limit and len(value) > limit:
        value = value[: limit - 1] + "…"
    return value


def table(headers, rows, limits=None):
    limits = limits or [None] * len(headers)
    print("| " + " | ".join(headers) + " |")
    print("| " + " | ".join("---" for _ in headers) + " |")
    for row in rows:
        print("| " + " | ".join(text(item, limit) for item, limit in zip(row, limits)) + " |")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("window_id", help="window_id cần rà soát")
    parser.add_argument("--packet", type=Path, default=PACKET)
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    parser.add_argument("--all", action="store_true", help="Hiện toàn bộ log và lần chạy giao thời gian")
    args = parser.parse_args()

    for path in (args.packet, args.manifest):
        if not path.is_file():
            parser.error(f"Không tìm thấy tệp: {path}")

    window = next(
        (item for item in read_jsonl(args.packet) if item.get("window_id") == args.window_id),
        None,
    )
    if window is None:
        parser.error(f"Không tìm thấy window_id: {args.window_id}")

    start, end = timestamp(window["window_start"]), timestamp(window["window_end"])
    candidate_ids = set(window.get("candidate_attack_ids") or [])
    overlapping = [
        run for run in read_jsonl(args.manifest)
        if run.get("target_host") == window.get("host")
        and timestamp(run["start_time_utc"]) < end
        and start < timestamp(run["end_time_utc"])
    ]
    overlapping.sort(key=lambda run: (run.get("attack_id") not in candidate_ids, run["start_time_utc"]))
    shown_runs = overlapping if args.all else overlapping[:20]

    print(f"# Đối chiếu cửa sổ {text(window['window_id'])}\n")
    table(
        ["Máy", "Bắt đầu UTC", "Kết thúc UTC", "Số log", "Nhãn gợi ý", "Kịch bản gợi ý"],
        [[window.get("host"), window["window_start"], window["window_end"],
          window.get("event_count"), window.get("candidate_label"),
          window.get("candidate_scenarios") or []]],
    )

    print("\n## 1. Biên bản chạy kịch bản giao với cửa sổ\n")
    table(
        ["Trong gợi ý?", "Kịch bản", "Attack ID", "Bắt đầu UTC", "Kết thúc UTC", "IP nguồn", "Tài khoản"],
        [["Có" if run.get("attack_id") in candidate_ids else "Không",
          run.get("scenario"), run.get("attack_id"), run.get("start_time_utc"),
          run.get("end_time_utc"), run.get("source_ip"), run.get("users") or []]
         for run in shown_runs],
    )
    if len(shown_runs) < len(overlapping):
        print(f"\nĐang hiện {len(shown_runs)}/{len(overlapping)} lần chạy. Dùng --all để xem đủ.")

    sources = {run.get("source_ip") for run in overlapping if run.get("source_ip")}
    users = {user for run in overlapping for user in (run.get("users") or [])}
    events = window.get("source_events") or []
    if args.all or not overlapping:
        relevant = events
    else:
        relevant = [
            event for event in events
            if event.get("src_ip") in sources
            or event.get("user") in users
            or any(ip in (event.get("raw_message") or "") for ip in sources)
        ]
    shown_events = relevant if args.all else relevant[:40]

    print("\n## 2. Log nguồn để đối chiếu\n")
    table(
        ["Thời gian UTC", "Process", "Loại", "Kết quả", "User", "IP nguồn", "Nội dung log"],
        [[event.get("event_time"), event.get("process"), event.get("event_type"),
          event.get("outcome"), event.get("user"), event.get("src_ip"),
          event.get("raw_message")]
         for event in shown_events],
        [None, None, None, None, None, None, 150],
    )
    print(f"\nĐang hiện {len(shown_events)}/{len(events)} log của cửa sổ.")
    if not args.all:
        print("Bộ lọc ưu tiên IP/tài khoản trong manifest. Dùng --all để xem toàn bộ log, kể cả log nền.")
    print("\nManifest ghi lại lần chạy; giao thời gian không tự xác lập nhãn cuối cùng.")


if __name__ == "__main__":
    main()
