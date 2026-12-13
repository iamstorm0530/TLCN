"""Read a timestamped, aggregate detector snapshot for report comparison.

Run on Monitoring Server from ~/tlcn/evaluation. No raw log text is exported.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    with sqlite3.connect(ROOT / "runtime/live/events.sqlite") as db:
        events_total = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        scored_total, first_end, last_end = db.execute(
            "SELECT COUNT(*), MIN(window_end), MAX(window_end) FROM scored"
        ).fetchone()
        pending_loki = db.execute(
            "SELECT COUNT(*) FROM scored WHERE pushed=0"
        ).fetchone()[0]
        model_counts = Counter()
        for (raw,) in db.execute("SELECT json FROM scored"):
            record = json.loads(raw)
            model_counts[record.get("model_sha256") or "not_recorded"] += 1

    alerts_path = ROOT / "runtime/live/alerts.jsonl"
    alert_lines = 0
    alert_ids = set()
    if alerts_path.exists():
        with alerts_path.open(encoding="utf-8") as stream:
            for line in stream:
                if line.strip():
                    alert_lines += 1
                    try:
                        alert_ids.add(json.loads(line).get("window_id"))
                    except json.JSONDecodeError:
                        pass
    alert_ids.discard(None)

    receipt = json.loads((ROOT / "runtime/active/deployment.json").read_text(
        encoding="utf-8"))
    result = {
        "captured_at_utc": now,
        "source": "Monitoring Server; complete current SQLite and alerts.jsonl files",
        "range_by_window_end_utc": {"first": first_end, "last": last_end},
        "events_total": events_total,
        "scored_windows_total": scored_total,
        "scored_pending_loki": pending_loki,
        "scored_by_model_sha256": dict(model_counts),
        "alerts_jsonl_lines": alert_lines,
        "alerts_distinct_window_ids": len(alert_ids),
        "active_model_sha256": receipt["model_sha256"],
        "active_decision_policy": receipt["decision_policy"],
        "note": "These are lifetime counts, not a Grafana panel filtered to a time range.",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
