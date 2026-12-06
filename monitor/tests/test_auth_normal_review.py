"""Exclusion checks for a candidate-only SSH/sudo review packet."""
import sys
import hashlib
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evaluation"))
from prepare_auth_normal_review import choose, frozen_auth_event_ids  # noqa: E402


def window(window_id, start, event_id):
    minute = int(start[14:16])
    end = start[:14] + f"{minute + 1:02d}" + start[16:]
    return {"window_id": window_id, "host": "test-host",
            "window_start": start, "window_end": end,
            "events": [{"event_id": event_id, "source_type": "ssh"}]}


class AuthCandidateSelectionTest(unittest.TestCase):
    def test_prior_frozen_review_events_require_matching_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "windows.jsonl"
            source.write_text(json.dumps({"events": [{"event_id": "prior"}]}) + "\n",
                              encoding="utf-8")
            report = {"status": "independent_human_auth_review_frozen",
                      "sha256": {"windows.jsonl": hashlib.sha256(source.read_bytes()).hexdigest()}}
            (root / "freeze.json").write_text(json.dumps(report), encoding="utf-8")
            self.assertEqual(frozen_auth_event_ids(root), {"prior"})
            source.write_text(json.dumps({"events": [{"event_id": "changed"}]}) + "\n",
                              encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                frozen_auth_event_ids(root)

    def test_training_test_manifest_and_window_overlap_are_excluded(self):
        rows = [
            window("training", "2026-12-01T00:00:00Z", "trained"),
            window("test", "2026-12-01T00:01:00Z", "heldout"),
            window("manifest", "2026-12-01T00:03:00Z", "attack"),
            window("eligible", "2026-12-01T00:06:00Z", "normal-a"),
            window("overlap", "2026-12-01T00:06:30Z", "normal-b"),
        ]
        interval = [(datetime(2026, 12, 1, 0, 3, tzinfo=timezone.utc),
                     datetime(2026, 12, 1, 0, 4, tzinfo=timezone.utc))]
        selected, counts = choose(rows, {"training"}, {"heldout"}, interval)
        self.assertEqual([row["window_id"] for row in selected], ["eligible"])
        self.assertEqual(counts["reused_training_or_test_event"], 2)
        self.assertEqual(counts["manifest_guard_overlap"], 1)
        self.assertEqual(counts["overlapping_candidate"], 1)


if __name__ == "__main__":
    unittest.main()
