"""Review audit and shadow-learning safeguards."""
import json
import tempfile
import unittest
from pathlib import Path

import human_review
import review_learning


class HumanReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.review_db = self.root / "human_reviews.sqlite"
        self.scored = {"window_id": "a" * 24, "hard_voting": 1,
                       "soft_voting": 0, "model_sha256": "model-v1"}

    def test_append_only_reviews_and_ai_snapshot(self):
        with self.assertRaisesRegex(ValueError, "Analyze with AI"):
            human_review.save_review(self.scored, "Admin A", "routine", "false_alarm",
                                     "accurate", "Routine maintenance logs", self.review_db)
        human_review.save_ai(self.scored["window_id"], "có vẻ là hoạt động thường lệ",
                             "deepseek-test", self.review_db)
        first = human_review.save_review(
            self.scored, "Admin A", "routine", "false_alarm", "accurate",
            "Routine maintenance logs", self.review_db)
        second = human_review.save_review(
            self.scored, "Admin B", "actionable", "useful", "inaccurate",
            "New authentication evidence\nfound", self.review_db)
        history = human_review.review_history(self.scored["window_id"], path=self.review_db)
        self.assertEqual([item["id"] for item in history], [second["id"], first["id"]])
        self.assertEqual(first["ai_verdict_at_review"], "có vẻ là hoạt động thường lệ")
        self.assertEqual(second["model_sha256"], "model-v1")
        self.assertEqual(second["reason"], "New authentication evidence found")
        self.assertEqual(self.review_db.stat().st_mode & 0o777, 0o600)

    def test_info_window_cannot_be_reviewed(self):
        info = {**self.scored, "hard_voting": 0, "soft_voting": 0}
        with self.assertRaisesRegex(ValueError, "Only flagged"):
            human_review.save_review(info, "Admin A", "routine", "false_alarm",
                                     "not_reviewed", "This is routine", self.review_db)

    def test_shadow_candidate_requires_nonoverlapping_both_classes(self):
        examples = [{"review_id": i + 1, "window_id": f"{i+1:024x}",
                     "host": "server", "start": float(i * 60), "end": float(i * 60 + 60),
                     "label": i % 2, "features": [float(i % 2), float(i)] + [0.0] * 11}
                    for i in range(50)]
        # This copy overlaps the first window and must not enter either split.
        examples.append({**examples[0], "review_id": 99, "window_id": "f" * 24,
                         "start": 30.0, "end": 90.0})
        train, test, status = review_learning.split_status(examples)
        self.assertEqual(status["overlapping_windows_excluded"], 1)
        self.assertTrue(status["ready_for_shadow_training"])
        result = review_learning.train_if_ready(train, test, status, "test-sha",
                                                self.root / "learning")
        self.assertEqual(result["result"], "shadow_candidate_created")
        self.assertEqual(review_learning.train_if_ready(
            train, test, status, "test-sha", self.root / "learning")["result"],
            "already_trained_for_these_reviews")
        self.assertTrue((Path(result["candidate_dir"]) / "triage.joblib").exists())


if __name__ == "__main__":
    unittest.main()
