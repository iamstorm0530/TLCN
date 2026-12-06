import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evaluation"))
from render_auth_review_evidence import render  # noqa: E402


class RenderAuthEvidenceTests(unittest.TestCase):
    def test_escapes_untrusted_log_text(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            packet = root / "packet"
            packet.mkdir()
            record = {"window_id": "abc", "host": "server",
                      "window_start": "2026-12-07T00:00:00Z",
                      "window_end": "2026-12-07T00:01:00Z", "event_count": 1,
                      "events": [{"event_time": "2026-12-07T00:00:01Z",
                                  "raw_message": "<script>alert(1)</script>"}]}
            source = packet / "windows.jsonl"
            source.write_text(json.dumps(record) + "\n", encoding="utf-8")
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            report = {"status": "candidate_only_pending_independent_human_review",
                      "source_sha256": {"windows.jsonl": digest}}
            (packet / "packet_manifest.json").write_text(json.dumps(report), encoding="utf-8")
            result = render(packet, root / "evidence.html")
            page = (root / "evidence.html").read_text(encoding="utf-8")
            self.assertEqual(result["log_rows"], 1)
            self.assertIn("&lt;script&gt;", page)
            self.assertNotIn("<script>", page)


if __name__ == "__main__":
    unittest.main()
