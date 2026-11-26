import json
import sys
from datetime import datetime, timedelta


WINDOW_SIZE = 60
SLIDE_SIZE = 30


def parse_time(value):
    return datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )


def load_events(input_file):
    events = []

    with open(input_file, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue

            event = json.loads(line)

            if event.get("event_time") is None:
                continue

            events.append(event)

    events.sort(
        key=lambda e: parse_time(e["event_time"])
    )

    return events


def create_windows(events):
    if not events:
        return []

    windows = []

    first_time = parse_time(events[0]["event_time"])

    aligned_second = (first_time.second // SLIDE_SIZE) * SLIDE_SIZE

    start_time = first_time.replace(
        second=aligned_second,
        microsecond=0
    ) - timedelta(seconds=SLIDE_SIZE)
    last_time = parse_time(events[-1]["event_time"])

    window_delta = timedelta(seconds=WINDOW_SIZE)
    slide_delta = timedelta(seconds=SLIDE_SIZE)

    window_id = 1

    while start_time <= last_time:

        end_time = start_time + window_delta

        window_events = [
            event
            for event in events
            if start_time <= parse_time(event["event_time"]) < end_time
        ]

        if window_events:
            windows.append({
                "window_id": window_id,
                "window_start": start_time.isoformat().replace(
                    "+00:00", "Z"
                ),
                "window_end": end_time.isoformat().replace(
                    "+00:00", "Z"
                ),
                "event_count": len(window_events),
                "events": window_events
            })

            window_id += 1

        start_time += slide_delta

    return windows


def save_windows(windows, output_file):

    with open(output_file, "w", encoding="utf-8") as f:

        for window in windows:
            f.write(
                json.dumps(
                    window,
                    ensure_ascii=False
                ) + "\n"
            )


def main():

    if len(sys.argv) != 3:
        print(
            "Usage: python3 windowing.py "
            "<input.jsonl> <output.jsonl>"
        )
        sys.exit(1)

    input_file = sys.argv[1]
    output_file = sys.argv[2]

    events = load_events(input_file)

    windows = create_windows(events)

    save_windows(windows, output_file)

    print(f"Input events : {len(events)}")
    print(f"Window size  : {WINDOW_SIZE} seconds")
    print(f"Slide size   : {SLIDE_SIZE} seconds")
    print(f"Windows      : {len(windows)}")
    print(f"Output       : {output_file}")


if __name__ == "__main__":
    main()
