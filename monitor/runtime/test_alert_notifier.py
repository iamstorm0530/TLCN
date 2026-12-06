"""Notification evidence, first-run behavior and overlap deduplication."""
import datetime as dt
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs

import alert_notifier as notifier
from alert_explainer import explain


class AlertTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = sqlite3.connect(self.root / "events.sqlite")
        self.addCleanup(self.source.close)
        self.source.executescript(
            "CREATE TABLE scored(id TEXT PRIMARY KEY, window_end TEXT, json TEXT, pushed INTEGER);"
            "CREATE TABLE events(id TEXT PRIMARY KEY, time REAL, host TEXT, received TEXT, json TEXT);"
        )
        self.state = notifier.state_connection(self.root / "state.sqlite")
        self.addCleanup(self.state.close)
        self.config = {
            "ALERT_EMAIL_FROM": "sender@example.com", "ALERT_EMAIL_TO": "recipient@example.com",
            "ALERT_SMTP_APP_PASSWORD": "test-only", "TWILIO_ACCOUNT_SID": "AC" + "a" * 32,
            "TWILIO_AUTH_TOKEN": "test-only", "TWILIO_FROM": "+14155550100",
            "TWILIO_TO": "+84792071154",
        }

    def insert_window(self, start_second, ident, hard=1, soft=1):
        start = dt.datetime(2026, 12, 4, 19, 53, tzinfo=dt.timezone.utc)
        begin = start + dt.timedelta(seconds=start_second)
        end = begin + dt.timedelta(minutes=1)
        scored = {"window_id": ident, "host": "ubuntu-server",
                  "window_start": begin.isoformat().replace("+00:00", "Z"),
                  "window_end": end.isoformat().replace("+00:00", "Z"),
                  "event_count": 3, "hard_voting": hard, "soft_voting": soft}
        self.source.execute("INSERT INTO scored VALUES(?,?,?,0)",
                            (ident, scored["window_end"], json.dumps(scored)))
        self.source.commit()
        return scored

    def insert_failures(self):
        start = dt.datetime(2026, 12, 4, 19, 53, tzinfo=dt.timezone.utc).timestamp()
        for index, offset in enumerate((35, 40, 45)):
            event = {"host": "ubuntu-server", "source_type": "ssh", "process": "sshd",
                     "event_type": "ssh_login", "outcome": "failure", "user": "ubuntu",
                     "src_ip": "192.168.10.30", "message":
                     "Failed password for ubuntu from 192.168.10.30"}
            self.source.execute("INSERT INTO events VALUES(?,?,?,?,?)",
                                (str(index), start + offset, "ubuntu-server", "", json.dumps(event)))
        self.source.commit()

    def test_explanation_is_observation_not_attacker_identity(self):
        self.insert_failures()
        scored = self.insert_window(0, "a" * 24)
        signal = notifier.notification(scored, notifier.window_events(self.source, scored))
        self.assertEqual(signal["level"], "High priority")
        self.assertEqual(signal["failed_ssh"], 3)
        self.assertEqual(signal["source_ip"], "192.168.10.30")
        self.assertTrue(signal["voice_eligible"])
        self.assertNotIn("Kali", json.dumps(signal))
        self.assertIn("not confirmed incidents", notifier.email_message(signal, self.config).get_content())

    def test_first_run_skips_history_and_overlapping_alerts_send_once(self):
        self.insert_failures()
        self.insert_window(-60, "z" * 24)
        self.assertTrue(notifier.bootstrap(self.state, self.source))
        self.assertEqual(self.state.execute("SELECT COUNT(*) FROM delivery").fetchone()[0], 0)
        self.insert_window(0, "a" * 24)
        self.insert_window(30, "b" * 24)
        with patch.object(notifier, "send_email", return_value="accepted") as mail, \
             patch.object(notifier, "send_voice", return_value="CA" + "b" * 32) as voice:
            result = notifier.tick(self.config, self.state, self.source)
        self.assertEqual(mail.call_count, 1)
        self.assertEqual(voice.call_count, 1)
        self.assertEqual([item["status"] for item in result],
                         ["sent", "sent", "cooldown", "cooldown"])
        self.assertEqual(notifier.tick(self.config, self.state, self.source), [])

    def test_warning_emails_and_high_also_calls_without_ssh_evidence(self):
        self.assertTrue(notifier.bootstrap(self.state, self.source))
        self.insert_window(0, "a" * 24, hard=1, soft=0)
        self.insert_window(30, "b" * 24, hard=1, soft=1)
        with patch.object(notifier, "send_email", return_value="accepted") as mail, \
             patch.object(notifier, "send_voice", return_value="CA" + "b" * 32) as voice:
            result = notifier.tick(self.config, self.state, self.source)
        self.assertEqual(mail.call_count, 2)
        self.assertEqual(voice.call_count, 1)
        self.assertEqual([(item["channel"], item["status"]) for item in result],
                         [("email", "sent"), ("email", "sent"), ("voice", "sent")])
        high = explain({"host": "ubuntu-server", "hard_voting": 1,
                        "soft_voting": 1}, [])
        self.assertTrue(high["voice_eligible"])
        self.assertIsNone(high["source_ip"])

    def test_distinct_high_signal_is_not_blocked_by_other_call(self):
        now = dt.datetime(2026, 12, 4, 20, 0, tzinfo=dt.timezone.utc)
        first = {"window_id": "a" * 24, "fingerprint": "first"}
        same = {"window_id": "b" * 24, "fingerprint": "first"}
        distinct = {"window_id": "c" * 24, "fingerprint": "second"}
        notifier.record(self.state, first, "voice", "sent", now)
        self.assertEqual(notifier.channel_status(self.state, same, "voice", now),
                         "cooldown")
        self.assertEqual(notifier.channel_status(self.state, distinct, "voice", now),
                         "send")

    def test_voice_alert_uses_vietnamese_speech(self):
        response = io.BytesIO(json.dumps({"sid": "CA" + "b" * 32}).encode())
        with patch.object(notifier.urllib.request, "urlopen", return_value=response) as post:
            notifier.send_voice({}, self.config)
        twiml = parse_qs(post.call_args.args[0].data.decode())["Twiml"][0]
        self.assertIn('language="vi-VN"', twiml)
        self.assertIn('voice="Google.vi-VN-Standard-A"', twiml)
        self.assertIn("Cảnh báo này chưa xác nhận có tấn công", twiml)


if __name__ == "__main__":
    unittest.main()
