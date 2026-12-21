"""Check Kappa math and invalid label handling with synthetic lists only."""

import importlib.util
import unittest
from pathlib import Path


PATH = Path(__file__).resolve().parents[1] / "evaluation/blind_review.py"
SPEC = importlib.util.spec_from_file_location("blind_review", PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class KappaTests(unittest.TestCase):
    def test_known_agreement(self):
        observed, expected, kappa = MODULE.cohen_kappa([0, 0, 1, 1], [0, 1, 1, 1])
        self.assertEqual((observed, expected, kappa), (0.75, 0.5, 0.5))

    def test_uninformative_single_class(self):
        observed, expected, kappa = MODULE.cohen_kappa([0, 0], [0, 0])
        self.assertEqual((observed, expected, kappa), (1.0, 1.0, None))

    def test_rejects_unaligned_labels(self):
        with self.assertRaises(ValueError):
            MODULE.cohen_kappa([0, 1], [0])


if __name__ == "__main__":
    unittest.main()
