"""Send deduplicated email and voice notifications for new scored windows.

The detector and its SQLite database are read only. The first live run starts
at the current database tail, so historical windows never trigger mail/calls.
Run ``--dry-run WINDOW_ID`` to inspect a notification without sending it.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import smtplib
import sqlite3
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

from alert_explainer import explain
from alert_policy import selected_alert


ROOT = Path(__file__).resolve().parent
SOURCE_DB = ROOT / "live/events.sqlite"
STATE_DB = ROOT / "live/notification_state.sqlite"
CONFIG_FILE = Path.home() / ".config/tlcn/alerts.env"
COOLDOWN = dt.timedelta(minutes=10)
E164 = re.compile(r"^\+[1-9][0-9]{7,14}$")
WINDOW_ID = re.compile(r"^[0-9a-f]{24}$")


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def load_config(path: Path = CONFIG_FILE) -> dict[str, str]:
    if not path.exists():
        return {}
    if path.stat().st_mode & 0o077:
        raise ValueError("alerts.env must have permissions 0600")
    config = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise ValueError("Invalid alerts.env line")
        config[key] = value.strip()
    return config


def configured_channels(config: dict[str, str]) -> tuple[bool, bool]:
    mail = all(config.get(key) for key in
               ("ALERT_EMAIL_FROM", "ALERT_EMAIL_TO", "ALERT_SMTP_APP_PASSWORD"))
    voice = all(config.get(key) for key in
                ("TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "TWILIO_FROM", "TWILIO_TO"))
    if mail and ("@" not in config["ALERT_EMAIL_FROM"] or "@" not in config["ALERT_EMAIL_TO"]):
        raise ValueError("Invalid email address in alerts.env")
    if voice:
        if not re.fullmatch(r"AC[0-9a-fA-F]{32}", config["TWILIO_ACCOUNT_SID"]):
            raise ValueError("Invalid Twilio Account SID")
        if not E164.fullmatch(config["TWILIO_FROM"]) or not E164.fullmatch(config["TWILIO_TO"]):
            raise ValueError("Twilio numbers must use E.164 format")
    return mail, voice


def source_connection():
    return sqlite3.connect("file:" + str(SOURCE_DB) + "?mode=ro", uri=True, timeout=5)


def window_events(db: sqlite3.Connection, scored: dict) -> list[dict]:
    start = dt.datetime.fromisoformat(scored["window_start"].replace("Z", "+00:00")).timestamp()
    end = dt.datetime.fromisoformat(scored["window_end"].replace("Z", "+00:00")).timestamp()
    rows = db.execute("SELECT json FROM events WHERE host=? AND time>=? AND time<? ORDER BY time,id LIMIT 5001",
                      (scored["host"], start, end)).fetchall()
    return [json.loads(raw) for (raw,) in rows]


def notification(scored: dict, events: list[dict]) -> dict:
    signal = explain(scored, events)
    fingerprint = "|".join(str(signal[key] or "") for key in
                           ("host", "level", "pattern", "source_ip", "account"))
    signal["fingerprint"] = hashlib.sha256(fingerprint.encode()).hexdigest()
    signal["detail_url"] = "http://127.0.0.1:8765/window/" + signal["window_id"]
    signal["observed_log_count"] = len(events)
    return signal


def email_message(signal: dict, config: dict[str, str]) -> EmailMessage:
    message = EmailMessage()
    message["From"] = config["ALERT_EMAIL_FROM"]
    message["To"] = config["ALERT_EMAIL_TO"]
    message["Subject"] = f"[{signal['level']}] Linux security logs: {signal['pattern']}"
    message.set_content("\n".join((
        "Linux security log review alert",
        f"Priority: {signal['level']}",
        f"Observed signal: {signal['pattern']}",
        f"Meaning: {signal['meaning']}",
        f"Server: {signal['host']}",
        f"Source IP in logs: {signal['source_ip'] or 'Not identified'}",
        f"Target account: {signal['account'] or 'Not identified'}",
        f"Failed SSH logins from this IP: {signal['failed_ssh']}",
        f"Window (UTC): {signal['window_start']} to {signal['window_end']}",
        f"Source logs available: {signal['observed_log_count']}",
        f"Review: {signal['detail_url']}",
        "Model flags are review priorities, not confirmed incidents.",
    )))
    return message


def send_email(signal: dict, config: dict[str, str]) -> str:
    message = email_message(signal, config)
    with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as smtp:
        smtp.ehlo()
        smtp.starttls(context=ssl.create_default_context())
        smtp.ehlo()
        smtp.login(config["ALERT_EMAIL_FROM"], config["ALERT_SMTP_APP_PASSWORD"])
        smtp.send_message(message)
    return "SMTP accepted message"


def send_voice(signal: dict, config: dict[str, str]) -> str:
    sid = config["TWILIO_ACCOUNT_SID"]
    url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Calls.json"
    spoken = ("Đây là cảnh báo ưu tiên cao từ hệ thống giám sát máy chủ. "
              "Vui lòng mở trang giám sát để kiểm tra. "
              "Cảnh báo này chưa xác nhận có tấn công.")
    twiml = ("<Response><Say language=\"vi-VN\" voice=\"Google.vi-VN-Standard-A\">"
             + xml_escape(spoken) + "</Say></Response>")
    body = urllib.parse.urlencode({"To": config["TWILIO_TO"],
                                   "From": config["TWILIO_FROM"],
                                   "Twiml": twiml}).encode()
    auth = base64.b64encode((sid + ":" + config["TWILIO_AUTH_TOKEN"]).encode()).decode()
    request = urllib.request.Request(url, data=body, method="POST",
                                     headers={"Authorization": "Basic " + auth,
                                              "Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(request, timeout=20) as response:
        result = json.load(response)
    call_sid = result.get("sid", "")
    if not re.fullmatch(r"CA[0-9a-fA-F]{32}", call_sid):
        raise RuntimeError("Twilio did not return a call SID")
    return call_sid


def state_connection(path: Path = STATE_DB) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS delivery(
            window_id TEXT NOT NULL, channel TEXT NOT NULL, fingerprint TEXT NOT NULL,
            status TEXT NOT NULL, attempted_utc TEXT NOT NULL,
            result TEXT NOT NULL DEFAULT '',
            PRIMARY KEY(window_id, channel));
        CREATE INDEX IF NOT EXISTS delivery_cooldown ON delivery(channel,fingerprint,status,attempted_utc);
    """)
    path.chmod(0o600)
    return db


def bootstrap(state: sqlite3.Connection, source: sqlite3.Connection) -> bool:
    if state.execute("SELECT 1 FROM state WHERE key='cursor'").fetchone():
        return False
    tail = source.execute("SELECT COALESCE(MAX(rowid),0) FROM scored").fetchone()[0]
    state.execute("INSERT INTO state VALUES('cursor',?)", (str(tail),))
    state.commit()
    return True


def channel_status(state: sqlite3.Connection, signal: dict, channel: str,
                   now: dt.datetime) -> str:
    if state.execute("SELECT 1 FROM delivery WHERE window_id=? AND channel=?",
                     (signal["window_id"], channel)).fetchone():
        return "already processed"
    since = (now - COOLDOWN).isoformat()
    recent = state.execute("SELECT 1 FROM delivery WHERE channel=? AND fingerprint=? "
                           "AND status IN ('sent','attempting','failed') "
                           "AND attempted_utc>=? LIMIT 1",
                           (channel, signal["fingerprint"], since)).fetchone()
    return "cooldown" if recent else "send"


def record(state: sqlite3.Connection, signal: dict, channel: str, status: str,
           now: dt.datetime, result="") -> None:
    state.execute("INSERT OR REPLACE INTO delivery VALUES(?,?,?,?,?,?)",
                  (signal["window_id"], channel, signal["fingerprint"],
                   status, now.isoformat(), result[:300]))
    state.commit()


def tick(config: dict[str, str], state: sqlite3.Connection,
         source: sqlite3.Connection) -> list[dict]:
    mail, voice = configured_channels(config)
    if not (mail or voice):
        raise ValueError("No notification channel is configured")
    if bootstrap(state, source):
        return [{"status": "initialized at current window; no historical alerts sent"}]
    cursor = int(state.execute("SELECT value FROM state WHERE key='cursor'").fetchone()[0])
    rows = source.execute("SELECT rowid,json FROM scored WHERE rowid>? ORDER BY rowid LIMIT 100",
                          (cursor,)).fetchall()
    results = []
    for rowid, raw in rows:
        scored = json.loads(raw)
        if selected_alert(scored):
            signal = notification(scored, window_events(source, scored))
            now = utc_now()
            for channel, enabled, eligible, sender in (
                ("email", mail, True, send_email),
                ("voice", voice, signal["voice_eligible"], send_voice),
            ):
                if not enabled or not eligible:
                    continue
                action = channel_status(state, signal, channel, now)
                if action != "send":
                    if action == "cooldown":
                        record(state, signal, channel, "suppressed", now, "overlapping alert cooldown")
                    results.append({"window_id": signal["window_id"], "channel": channel,
                                    "status": action})
                    continue
                # Mark before the network call. A timeout may have been accepted by the
                # provider, so an uncertain delivery is never automatically repeated.
                record(state, signal, channel, "attempting", now)
                try:
                    provider_result = sender(signal, config)
                    record(state, signal, channel, "sent", now, provider_result)
                    status = "sent"
                except (OSError, smtplib.SMTPException, urllib.error.URLError,
                        ValueError, RuntimeError) as exc:
                    record(state, signal, channel, "failed", now, type(exc).__name__)
                    status = "failed"
                results.append({"window_id": signal["window_id"], "channel": channel,
                                "status": status})
        state.execute("UPDATE state SET value=? WHERE key='cursor'", (str(rowid),))
        state.commit()
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="Process new windows once")
    parser.add_argument("--dry-run", metavar="WINDOW_ID", help="Show a window alert without sending")
    parser.add_argument("--check-config", action="store_true", help="Report configured channels without secrets")
    args = parser.parse_args()
    if args.dry_run:
        if not WINDOW_ID.fullmatch(args.dry_run):
            parser.error("Invalid window ID")
        with source_connection() as source:
            row = source.execute("SELECT json FROM scored WHERE id=?", (args.dry_run,)).fetchone()
            if not row:
                parser.error("Window not found")
            scored = json.loads(row[0])
            print(json.dumps(notification(scored, window_events(source, scored)), indent=2))
        return
    config = load_config()
    mail, voice = configured_channels(config)
    if args.check_config:
        print(json.dumps({"email_ready": mail, "voice_ready": voice}))
        return
    if not (mail or voice):
        parser.error("Configure alerts.env before enabling notifications")
    with source_connection() as source, state_connection() as state:
        while True:
            for result in tick(config, state, source):
                print(json.dumps(result), flush=True)
            if args.once:
                return
            time.sleep(10)


if __name__ == "__main__":
    main()
