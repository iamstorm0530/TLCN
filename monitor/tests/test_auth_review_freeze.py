"""Check that a Human review cannot be frozen against changed source data."""
import csv
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evaluation"))
from freeze_auth_review import REVIEW_FIELDS, freeze, sha256  # noqa: E402


class AuthFreezeTests(unittest.TestCase):
    def test_freeze_binds_review_to_packet_and_attestation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            packet = root / "packet"
            packet.mkdir()
            window = {"window_id": "w1", "events": [{"event_id": "e1"}]}
            (packet / "windows.jsonl").write_text(json.dumps(window) + "\n", encoding="utf-8")
            row = dict.fromkeys(REVIEW_FIELDS, "")
            row.update(window_id="w1", event_ids_sha256=hashlib.sha256(b"e1").hexdigest(),
                       event_count="1", human_label="0", reviewer="Human A",
                       human_reason="Confirmed routine from original log")
            for path in (packet / "review_template.csv", root / "review.csv"):
                with path.open("w", encoding="utf-8", newline="") as stream:
                    writer = csv.DictWriter(stream, REVIEW_FIELDS)
                    writer.writeheader()
                    writer.writerow(row)
            manifest = {"status": "candidate_only_pending_independent_human_review",
                        "source_sha256": {name: sha256(packet / name)
                                          for name in ("windows.jsonl", "review_template.csv")}}
            (packet / "packet_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            attestation = {"independent_human_review_confirmed": True,
                           "reviewer_assignments_confirmed": True,
                           "source_workbook_sha256": "source-workbook-digest",
                           "review_csv_sha256": sha256(root / "review.csv")}
            attestation_path = root / "attestation.json"
            attestation_path.write_text(json.dumps(attestation), encoding="utf-8")
            result = freeze(packet, root / "review.csv", attestation_path, root / "frozen")
            self.assertEqual(result["normal_windows"], 1)
            self.assertEqual(result["status"], "independent_human_auth_review_frozen")

            row["human_label"] = "1"
            with (root / "review.csv").open("w", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, REVIEW_FIELDS)
                writer.writeheader()
                writer.writerow(row)
            with self.assertRaisesRegex(ValueError, "attestation"):
                freeze(packet, root / "review.csv", attestation_path, root / "should_not_exist")


if __name__ == "__main__":
    unittest.main()
