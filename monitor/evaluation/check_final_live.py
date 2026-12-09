"""Read-only check of the active Human-evaluated model and recent live windows."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ACTIVE = ROOT / "runtime/active"
LIVE = ROOT / "runtime/live"
MODEL_STATUS = "human_heldout_evaluated"
DECISION_POLICY = "hard_voting_two_of_three"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def seconds_since(value: str, now: datetime) -> float:
    return (now - datetime.fromisoformat(value.replace("Z", "+00:00"))).total_seconds()


def percentile(values: list[float], percentage: int) -> float | None:
    if not values:
        return None
    index = (len(values) - 1) * percentage / 100
    lo = int(index)
    hi = min(lo + 1, len(values) - 1)
    return values[lo] + (values[hi] - values[lo]) * (index - lo)


def main() -> None:
    now = datetime.now(timezone.utc)
    receipt = json.loads((ACTIVE / "deployment.json").read_text(encoding="utf-8"))
    status = json.loads((LIVE / "status.json").read_text(encoding="utf-8"))
    model_hash = sha256(ACTIVE / "models.joblib")

    metrics_path = (ROOT / receipt["metrics_relative_path"]).resolve()
    if ROOT.resolve() not in metrics_path.parents:
        raise ValueError("Deployment metrics path is outside the project")
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    metrics_hash = sha256(metrics_path)

    cutoff = (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    uri = "file:" + str(LIVE / "events.sqlite") + "?mode=ro"
    with sqlite3.connect(uri, uri=True, timeout=5) as db:
        latest_row = db.execute(
            "SELECT json FROM scored ORDER BY window_end DESC LIMIT 1"
        ).fetchone()
        recent_rows = db.execute(
            "SELECT json FROM scored WHERE window_end>=? ORDER BY window_end DESC",
            (cutoff,),
        ).fetchall()
    if latest_row is None:
        raise ValueError("No scored windows are stored")
    latest = json.loads(latest_row[0])
    recent = [json.loads(row[0]) for row in recent_rows]
    latest_age = seconds_since(latest["window_end"], now)
    status_age = seconds_since(status["at_utc"], now)
    current = [row for row in recent if row.get("model_sha256") == model_hash]
    latencies = sorted(float(row["processing_latency_seconds"]) for row in current)

    checks = {
        "model_matches_receipt": receipt.get("model_sha256") == model_hash,
        "metrics_match_receipt": receipt.get("metrics_sha256") == metrics_hash,
        "locked_test_matches_receipt": (
            metrics.get("status") == "independent_human_window_test_scored"
            and metrics.get("acceptance_passed") is True
            and metrics.get("reports", {}).get("focused_candidate", {}).get("model_sha256")
            == model_hash
            and metrics.get("human_freeze_sha256") == receipt.get("test_freeze_sha256")
            and metrics.get("model_lock_sha256") == receipt.get("model_lock_sha256")
        ),
        "receipt_uses_human_hard_vote": (
            receipt.get("label_policy") == "independent_human_review"
            and receipt.get("decision_policy") == DECISION_POLICY
            and receipt.get("test_windows") == 23
        ),
        "detector_status_matches": status.get("model_status") == MODEL_STATUS,
        "latest_window_matches": (
            latest.get("model_status") == MODEL_STATUS
            and latest.get("model_sha256") == model_hash
            and latest.get("decision_policy") == DECISION_POLICY
            and int(latest.get("alert_decision", -1))
            == int(latest.get("hard_voting", -2))
        ),
        "recent_windows_match": bool(recent) and all(
            row.get("model_status") == MODEL_STATUS
            and row.get("model_sha256") == model_hash
            and row.get("decision_policy") == DECISION_POLICY
            and int(row.get("alert_decision", -1)) == int(row.get("hard_voting", -2))
            for row in recent
        ),
        "detector_status_fresh": 0 <= status_age <= 120,
        "latest_window_fresh": 0 <= latest_age <= 180,
        "loki_queue_empty": status.get("pending_loki") == 0,
    }
    result = {
        "checked_at_utc": now.isoformat(),
        "healthy": all(checks.values()),
        "checks": checks,
        "active_model_sha256": model_hash,
        "model_status": status.get("model_status"),
        "decision_policy": receipt.get("decision_policy"),
        "status_age_seconds": round(status_age, 3),
        "latest_window_end": latest["window_end"],
        "latest_window_age_seconds": round(latest_age, 3),
        "pending_loki": status.get("pending_loki"),
        "last_hour": {
            "windows": len(recent),
            "alerts": sum(int(row.get("alert_decision", 0)) == 1 for row in recent),
            "hard_votes": sum(int(row.get("hard_voting", 0)) == 1 for row in recent),
            "soft_votes": sum(int(row.get("soft_voting", 0)) == 1 for row in recent),
            "processing_latency_seconds": {
                "samples": len(latencies),
                "p50": percentile(latencies, 50),
                "p95": percentile(latencies, 95),
                "definition": "alert_time minus window_end; not attack-onset latency",
            },
        },
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if not result["healthy"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
