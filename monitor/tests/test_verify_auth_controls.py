import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evaluation"))
from verify_auth_controls import verify  # noqa: E402


class VerifyAuthControlsTests(unittest.TestCase):
    def test_matches_only_sudo_failure_for_expected_account(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            packet, manifests = root / "packet", root / "manifests"
            packet.mkdir()
            manifests.mkdir()
            control = {"run_id": "c1", "intended_role": "benign_auth_control_candidate",
                       "review_status": "pending_human_review", "account": "ubuntu",
                       "start_time_utc": "2026-12-07T00:00:00Z",
                       "end_time_utc": "2026-12-07T00:00:02Z",
                       "expected_password_required": True}
            (manifests / "c1.json").write_text(json.dumps(control), encoding="utf-8")
            window = {"window_id": "w1", "events": [
                {"event_id": "a", "event_time": "2026-12-07T00:00:01Z",
                 "source_type": "sudo", "outcome": "failure", "user": "ubuntu"},
                {"event_id": "b", "event_time": "2026-12-07T00:00:01Z",
                 "source_type": "sudo", "outcome": "failure", "user": "other"}]}
            source = packet / "windows.jsonl"
            source.write_text(json.dumps(window) + "\n", encoding="utf-8")
            report = {"status": "candidate_only_pending_independent_human_review",
                      "source_sha256": {"windows.jsonl": hashlib.sha256(source.read_bytes()).hexdigest()}}
            (packet / "packet_manifest.json").write_text(json.dumps(report), encoding="utf-8")
            result = verify(packet, manifests, root / "coverage.json")
            self.assertEqual(result["captured_runs"], 1)
            self.assertEqual(result["coverage"][0]["matching_source_events"], 1)
            self.assertEqual(result["status"], "control_log_coverage_not_human_label")


if __name__ == "__main__":
    unittest.main()
