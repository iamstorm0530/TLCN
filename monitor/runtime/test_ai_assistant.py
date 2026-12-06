"""Tests for read-only event selection, safe rendering and DeepSeek response validation."""
import json
import datetime as dt
import sqlite3
import tempfile
import threading
import unittest
import urllib.request
import urllib.error
from pathlib import Path
from unittest.mock import patch

import ai_assistant as assistant
import human_review


class AssistantTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "events.sqlite"
        self.window_id = "a" * 24
        self.scored = {
            "window_id": self.window_id, "host": "ubuntu-server",
            "window_start": "2026-12-04T17:05:00Z",
            "window_end": "2026-12-04T17:06:00Z",
            "event_count": 1, "hard_voting": 1, "soft_voting": 0,
        }
        with sqlite3.connect(self.database) as db:
            db.executescript(
                "CREATE TABLE scored(id TEXT PRIMARY KEY, window_end TEXT, json TEXT, pushed INTEGER);"
                "CREATE TABLE events(id TEXT PRIMARY KEY, time REAL, host TEXT, received TEXT, json TEXT);"
            )
            db.execute("INSERT INTO scored VALUES(?,?,?,0)",
                       (self.window_id, self.scored["window_end"], json.dumps(self.scored)))
            for index, offset in enumerate((-1, 5, 60)):
                event = {"event_id": str(index), "event_time": "2026-12-04T17:05:05Z",
                         "host": "ubuntu-server", "process": "sshd",
                         "message": "Failed password for alice from 192.168.10.30",
                         "raw_message": "<13>sshd: Failed password for alice",
                         "user": "alice", "src_ip": "192.168.10.30"}
                db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
                           (str(index), assistant.utc_seconds(self.scored["window_start"]) + offset,
                            "ubuntu-server", "", json.dumps(event)))
        self.database_patch = patch.object(assistant, "DATABASE", self.database)
        self.database_patch.start()
        self.addCleanup(self.database_patch.stop)

    def test_load_window_uses_half_open_event_time(self):
        scored, events = assistant.load_window(self.window_id)
        self.assertEqual(scored["window_id"], self.window_id)
        self.assertEqual([event["event_id"] for event in events], ["1"])

    def test_context_pseudonymizes_account_and_ip(self):
        scored, events = assistant.load_window(self.window_id)
        events[0]["message"] += " token=privatevalue sk-abcdefghijklmnop"
        context = assistant.model_context(scored, events)
        serialized = json.dumps(context)
        self.assertNotIn("alice", serialized)
        self.assertNotIn("192.168.10.30", serialized)
        self.assertNotIn("privatevalue", serialized)
        self.assertNotIn("sk-abcdefghijklmnop", serialized)
        self.assertIn("USER_1", serialized)
        self.assertIn("IP_1", serialized)

    def test_analysis_validates_evidence_and_does_not_change_db(self):
        answer = {
            "verdict": "cần điều tra", "summary": "Một đăng nhập thất bại.",
            "evidence": [{"index": 0, "reason": "sshd báo lỗi"},
                         {"index": 999, "reason": "bịa"}],
            "log_notes": [{"index": 0, "meaning": "Thử đăng nhập thất bại"}],
            "next_checks": ["Đối chiếu phiên SSH"],
        }
        assistant._cache.clear()
        with patch.object(assistant, "completion", return_value=json.dumps(answer)) as call:
            result = assistant.analyze(self.window_id)
            self.assertEqual(result["verdict"], "cần điều tra")
            self.assertEqual(len(result["evidence"]), 1)
            self.assertEqual(result["log_notes"]["0"], "Thử đăng nhập thất bại")
            self.assertEqual(assistant.analyze(self.window_id), result)
            self.assertEqual(call.call_count, 1)
        with sqlite3.connect(self.database) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM scored").fetchone()[0], 1)

    def test_html_escapes_log_message(self):
        with sqlite3.connect(self.database) as db:
            event = json.loads(db.execute("SELECT json FROM events WHERE id='1'").fetchone()[0])
            event["message"] = "<script>alert(1)</script>"
            db.execute("UPDATE events SET json=? WHERE id='1'", (json.dumps(event),))
        output = assistant.window_page(self.window_id)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", output)
        self.assertNotIn("<td><script>alert(1)</script>", output)

    def test_navigation_and_readable_window_list(self):
        detail = assistant.window_page(self.window_id)
        index = assistant.index_page()
        self.assertIn("← Overview", detail)
        self.assertIn("Window list", detail)
        self.assertIn("🤖 Analyze with AI", index)
        self.assertIn("Flagged windows", index)
        self.assertIn("lang='en'", detail)
        self.assertIn("The assistant replies in Vietnamese", detail)
        self.assertIn("split('\\n')", assistant.JS)

    def test_human_routine_moves_to_reviewed_view_without_changing_model_flag(self):
        review_db = Path(self.temp.name) / "reviews.sqlite"
        with patch.object(assistant, "review_history", side_effect=lambda window_id, limit=5:
                          human_review.review_history(window_id, limit, review_db)), \
             patch.object(assistant, "latest_ai", side_effect=lambda window_id:
                          human_review.latest_ai(window_id, review_db)), \
             patch.object(assistant, "latest_review_decisions", side_effect=lambda:
                          human_review.latest_review_decisions(review_db)):
            self.assertIn(self.window_id, assistant.index_page())
            human_review.save_ai(self.window_id, "có vẻ là hoạt động thường lệ",
                                 "test-model", review_db)
            # The AI verdict alone cannot close a machine-flagged window.
            self.assertIn(self.window_id, assistant.index_page())
            human_review.save_review(self.scored, "Admin A", "routine", "false_alarm",
                                     "accurate", "Expected service maintenance", review_db)
            self.assertNotIn(self.window_id, assistant.index_page())
            self.assertIn(self.window_id, assistant.index_page("routine"))
            self.assertIn("not ground-truth Normal training examples",
                          assistant.index_page("routine"))
            human_review.save_review(self.scored, "Admin B", "actionable", "useful",
                                     "inaccurate", "Correlated unexpected SSH failures", review_db)
            self.assertIn(self.window_id, assistant.index_page())
            self.assertNotIn(self.window_id, assistant.index_page("routine"))
        with sqlite3.connect(self.database) as db:
            stored = json.loads(db.execute("SELECT json FROM scored WHERE id=?",
                                          (self.window_id,)).fetchone()[0])
        self.assertEqual(stored["hard_voting"], 1)

    def test_reviewed_routine_remains_visible_beyond_recent_scored_rows(self):
        with sqlite3.connect(self.database) as db:
            for index in range(201):
                row = {**self.scored, "window_id": f"{index:024x}",
                       "window_end": "2026-12-05T17:06:00Z"}
                db.execute("INSERT INTO scored VALUES(?,?,?,0)",
                           (row["window_id"], row["window_end"], json.dumps(row)))
        result = assistant.recent_alerts(
            reviewed_routine=True, decisions={self.window_id: "routine"})
        self.assertEqual([row["window_id"] for row in result], [self.window_id])

    def test_raw_log_page_is_for_exact_event_and_window(self):
        rendered = assistant.event_page("1", self.window_id)
        self.assertIn("&lt;13&gt;sshd: Failed password for alice", rendered)
        self.assertIn("← Back to window", rendered)
        with self.assertRaises(LookupError):
            assistant.event_page("0", self.window_id)

    def test_all_logs_link_opens_one_raw_record(self):
        rendered = assistant.event_page("1", "Tất cả")
        self.assertIn("&lt;13&gt;sshd: Failed password for alice", rendered)
        self.assertIn("href='/'", rendered)

    def test_chat_accepts_vietnamese_and_requests_vietnamese_answer(self):
        question = "Vì sao cửa sổ này bị đánh dấu?"
        with patch.object(assistant, "completion", return_value="Cần kiểm tra log SSH.") as call:
            answer = assistant.chat(self.window_id, question, [])
        self.assertEqual(answer, "Cần kiểm tra log SSH.")
        messages = call.call_args.args[0]
        self.assertIn("Luôn trả lời bằng tiếng Việt", messages[0]["content"])
        self.assertIn(question, messages[-1]["content"])
        self.assertIn("Hãy trả lời câu hỏi này bằng tiếng Việt", messages[-1]["content"])

    def test_chat_keeps_real_source_ip_local_and_explains_it_to_operator(self):
        question = "IP 192.168.10.30 đã làm gì?"
        with patch.object(assistant, "completion", return_value="IP_1 thử đăng nhập.") as call:
            answer = assistant.chat(self.window_id, question, [])
        sent = json.dumps(call.call_args.args[0], ensure_ascii=False)
        self.assertNotIn("192.168.10.30", sent)
        self.assertIn("IP_1", sent)
        self.assertEqual(answer, "192.168.10.30 thử đăng nhập.")

    def test_dashboard_summary_reads_current_interval_without_changing_scores(self):
        before = self.database.read_bytes()
        now = dt.datetime(2026, 12, 4, 17, 10, tzinfo=dt.timezone.utc)
        with patch.object(assistant, "latest_review_decisions", return_value={self.window_id: "routine"}):
            snapshot = assistant.dashboard_snapshot(1, now=now)
        self.assertEqual(snapshot["events_received"], 3)
        self.assertEqual(snapshot["windows_analyzed"], 1)
        self.assertEqual(snapshot["windows_flagged"], 1)
        self.assertEqual(snapshot["warning"], 1)
        self.assertEqual(snapshot["reviewed_routine"], 1)
        self.assertEqual(snapshot["recent_flagged"][0]["human_review"], "routine")
        self.assertNotIn("alice", json.dumps(snapshot))
        self.assertEqual(self.database.read_bytes(), before)

    def test_dashboard_chat_refuses_unrelated_request_without_external_call(self):
        with patch.object(assistant, "dashboard_snapshot", return_value={"hours": 1}), \
             patch.object(assistant, "completion") as call:
            result = assistant.dashboard_chat("Dự báo thời tiết và bóng đá", [])
        self.assertEqual(result["answer"], assistant.OUT_OF_SCOPE)
        call.assert_not_called()

    def test_dashboard_chat_uses_aggregate_and_redacts_question_ip(self):
        with patch.object(assistant, "dashboard_snapshot", return_value={"hours": 1, "windows_flagged": 2}), \
             patch.object(assistant, "completion", return_value="Có hai cửa sổ cần kiểm tra.") as call:
            result = assistant.dashboard_chat("IP 192.168.10.30 trong log có gì?", [])
        sent = json.dumps(call.call_args.args[0], ensure_ascii=False)
        self.assertEqual(result["answer"], "Có hai cửa sổ cần kiểm tra.")
        self.assertIn("IP_OTHER", sent)
        self.assertNotIn("192.168.10.30", sent)
        self.assertNotIn("Failed password", sent)

    def test_dashboard_api_allows_only_grafana_origin(self):
        with patch.object(assistant, "PORT", 0), \
             patch.object(assistant, "dashboard_snapshot", return_value={"hours": 1}):
            server = assistant.ThreadingHTTPServer(("127.0.0.1", 0), assistant.Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with patch.object(assistant, "PORT", server.server_port):
                    url = f"http://127.0.0.1:{server.server_port}/api/dashboard-snapshot"
                    allowed = urllib.request.Request(url, headers={"Origin": "http://127.0.0.1:3000"})
                    with urllib.request.urlopen(allowed, timeout=3) as response:
                        self.assertEqual(response.headers["Access-Control-Allow-Origin"],
                                         "http://127.0.0.1:3000")
                        self.assertEqual(json.load(response)["snapshot"]["hours"], 1)
                    alternate = urllib.request.Request(url, headers={"Origin": "http://127.0.0.1:13000"})
                    with urllib.request.urlopen(alternate, timeout=3) as response:
                        self.assertEqual(response.headers["Access-Control-Allow-Origin"],
                                         "http://127.0.0.1:13000")
                    denied = urllib.request.Request(url, headers={"Origin": "http://evil.example"})
                    with self.assertRaises(urllib.error.HTTPError) as failure:
                        urllib.request.urlopen(denied, timeout=3)
                    self.assertEqual(failure.exception.code, 403)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)

    def test_window_shows_observed_signal_without_naming_kali(self):
        rendered = assistant.window_page(self.window_id)
        self.assertIn("Failed SSH login", rendered)
        self.assertIn("192.168.10.30", rendered)
        self.assertNotIn("Kali", rendered)

    def test_human_review_http_endpoint_keeps_score_unchanged(self):
        review_db = Path(self.temp.name) / "reviews.sqlite"
        with patch.object(assistant, "latest_ai", return_value=None), \
             patch.object(assistant, "review_history", return_value=[]):
            rendered = assistant.window_page(self.window_id)
        self.assertIn("Assessment stages", rendered)
        self.assertIn("Save human review", rendered)
        original_score = self.database.read_bytes()
        with patch.object(assistant, "save_review", side_effect=lambda *args: human_review.save_review(
                *args, path=review_db)):
            server = assistant.ThreadingHTTPServer(("127.0.0.1", 0), assistant.Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                payload = {"window_id": self.window_id, "reviewer": "Admin A",
                           "decision": "routine", "machine_rating": "false_alarm",
                           "ai_rating": "not_reviewed", "reason": "Expected service maintenance"}
                request = urllib.request.Request(
                    f"http://127.0.0.1:{server.server_port}/api/review",
                    data=json.dumps(payload).encode(), method="POST",
                    headers={"Content-Type": "application/json",
                             "X-TLCN-CSRF": assistant._csrf})
                with urllib.request.urlopen(request, timeout=3) as response:
                    result = json.load(response)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)
        self.assertEqual(result["review"]["decision"], "routine")
        self.assertEqual(len(human_review.review_history(self.window_id, path=review_db)), 1)
        self.assertEqual(self.database.read_bytes(), original_score)

    def test_ai_assessment_restores_ip_only_after_external_response(self):
        answer = {"verdict": "cần điều tra", "summary": "IP_1 đăng nhập sai.",
                  "evidence": [{"index": 0, "reason": "IP_1 thử mật khẩu"}],
                  "log_notes": [{"index": 0, "meaning": "IP_1 bị từ chối"}],
                  "next_checks": ["Kiểm tra IP_1"]}
        assistant._cache.clear()
        with patch.object(assistant, "completion", return_value=json.dumps(answer)) as call:
            result = assistant.analyze(self.window_id)
        self.assertNotIn("192.168.10.30", json.dumps(call.call_args.args[0]))
        self.assertIn("192.168.10.30", result["summary"])
        self.assertIn("192.168.10.30", result["evidence"][0]["reason"])


if __name__ == "__main__":
    unittest.main()
