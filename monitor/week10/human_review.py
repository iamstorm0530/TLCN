"""Append-only human feedback for flagged windows; source scores stay immutable."""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
REVIEW_DB = ROOT / "live/human_reviews.sqlite"
DECISIONS = {"actionable", "routine", "uncertain"}
MACHINE_RATINGS = {"useful", "false_alarm", "uncertain"}
AI_RATINGS = {"accurate", "inaccurate", "not_reviewed"}
AI_VERDICTS = {"có vẻ là hoạt động thường lệ", "cần điều tra", "chưa đủ dữ liệu"}


def connect(path: Path = REVIEW_DB) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=5)
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE IF NOT EXISTS ai_assessment (
            window_id TEXT PRIMARY KEY, verdict TEXT NOT NULL,
            model_name TEXT NOT NULL, analyzed_at_utc TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS human_review (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            window_id TEXT NOT NULL, reviewed_at_utc TEXT NOT NULL,
            reviewer TEXT NOT NULL, decision TEXT NOT NULL,
            machine_rating TEXT NOT NULL, ai_rating TEXT NOT NULL,
            reason TEXT NOT NULL, machine_hard INTEGER NOT NULL,
            machine_soft INTEGER NOT NULL, model_sha256 TEXT NOT NULL,
            ai_verdict_at_review TEXT);
        CREATE INDEX IF NOT EXISTS human_review_window
            ON human_review(window_id, id DESC);
    """)
    path.chmod(0o600)
    return db


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def save_ai(window_id: str, verdict: str, model_name: str,
            path: Path = REVIEW_DB) -> None:
    if verdict not in AI_VERDICTS:
        raise ValueError("Invalid AI verdict")
    with connect(path) as db:
        db.execute("INSERT OR REPLACE INTO ai_assessment VALUES(?,?,?,?)",
                   (window_id, verdict, model_name, now_utc()))


def latest_ai(window_id: str, path: Path = REVIEW_DB) -> dict | None:
    with connect(path) as db:
        row = db.execute("SELECT * FROM ai_assessment WHERE window_id=?",
                         (window_id,)).fetchone()
    return dict(row) if row else None


def review_history(window_id: str, limit: int = 5,
                   path: Path = REVIEW_DB) -> list[dict]:
    with connect(path) as db:
        rows = db.execute("SELECT * FROM human_review WHERE window_id=? "
                          "ORDER BY id DESC LIMIT ?", (window_id, limit)).fetchall()
    return [dict(row) for row in rows]


def latest_review_decisions(path: Path = REVIEW_DB) -> dict[str, str]:
    """Current operational disposition per window; older reviews stay in history."""
    with connect(path) as db:
        rows = db.execute("SELECT review.window_id, review.decision FROM human_review AS review "
                          "JOIN (SELECT window_id, MAX(id) AS id FROM human_review "
                          "GROUP BY window_id) AS latest ON review.id=latest.id").fetchall()
    return {row["window_id"]: row["decision"] for row in rows}


def validate_text(value: object, label: str, minimum: int, maximum: int) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be text")
    value = " ".join(value.split())
    if not minimum <= len(value) <= maximum or any(ord(c) < 32 for c in value):
        raise ValueError(f"{label} must be {minimum}-{maximum} printable characters")
    return value


def save_review(scored: dict, reviewer: object, decision: object,
                machine_rating: object, ai_rating: object, reason: object,
                path: Path = REVIEW_DB) -> dict:
    if not (scored.get("hard_voting") or scored.get("soft_voting")):
        raise ValueError("Only flagged windows need human review")
    reviewer = validate_text(reviewer, "Reviewer name", 2, 80)
    reason = validate_text(reason, "Reason", 12, 1200)
    if decision not in DECISIONS or machine_rating not in MACHINE_RATINGS or ai_rating not in AI_RATINGS:
        raise ValueError("Invalid human assessment")
    window_id = scored["window_id"]
    with connect(path) as db:
        ai = db.execute("SELECT verdict FROM ai_assessment WHERE window_id=?",
                        (window_id,)).fetchone()
        if not ai and ai_rating != "not_reviewed":
            raise ValueError("Analyze with AI before rating its assessment")
        record = (window_id, now_utc(), reviewer, decision, machine_rating,
                  ai_rating, reason, int(bool(scored.get("hard_voting"))),
                  int(bool(scored.get("soft_voting"))),
                  str(scored.get("model_sha256") or ""), ai["verdict"] if ai else None)
        cursor = db.execute("INSERT INTO human_review (window_id, reviewed_at_utc, "
                            "reviewer, decision, machine_rating, ai_rating, reason, "
                            "machine_hard, machine_soft, model_sha256, ai_verdict_at_review) "
                            "VALUES (?,?,?,?,?,?,?,?,?,?,?)", record)
        row = db.execute("SELECT * FROM human_review WHERE id=?",
                         (cursor.lastrowid,)).fetchone()
    return dict(row)
