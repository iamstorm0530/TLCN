"""Operational policy must retain legacy decisions and honor the locked vote."""
import unittest

from alert_policy import selected_alert


class AlertPolicyTests(unittest.TestCase):
    def test_locked_hard_vote_ignores_soft_only_signal(self):
        self.assertFalse(selected_alert({"decision_policy": "hard_voting_two_of_three",
                                         "hard_voting": 0, "soft_voting": 1}))
        self.assertTrue(selected_alert({"decision_policy": "hard_voting_two_of_three",
                                        "hard_voting": 1, "soft_voting": 0}))

    def test_legacy_rows_keep_either_vote(self):
        self.assertTrue(selected_alert({"hard_voting": 0, "soft_voting": 1}))
        self.assertFalse(selected_alert({"hard_voting": 0, "soft_voting": 0}))


if __name__ == "__main__":
    unittest.main()
