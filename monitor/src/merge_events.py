import json
import glob
from datetime import datetime

INPUT_PATTERN = "/home/monitor/tlcn/data/parsed/*.jsonl"
OUTPUT_FILE = "/home/monitor/tlcn/data/parsed/all_events.jsonl"

events = []

for file_path in glob.glob(INPUT_PATTERN):
    if file_path == OUTPUT_FILE:
        continue

    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                events.append(json.loads(line))

events.sort(
    key=lambda x: datetime.fromisoformat(
        x["event_time"].replace("Z", "+00:00")
    )
)

with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
    for event in events:
        f.write(
            json.dumps(event, ensure_ascii=False) + "\n"
        )

print(f"Input events : {len(events)}")
print(f"Output file  : {OUTPUT_FILE}")
