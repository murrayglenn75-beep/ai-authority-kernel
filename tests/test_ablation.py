import unittest

from aak.ablation import Trial, compare_ablation


class AblationTests(unittest.TestCase):
    def test_paired_delta_and_actual_usage(self):
        baseline = [Trial("a", "1", False, 1.0), Trial("b", "1", True, 2.0)]
        candidate = [Trial("b", "1", True, 3.0), Trial("a", "1", True, 2.0, True)]
        result = compare_ablation(baseline, candidate)
        self.assertEqual(result.trials, 2)
        self.assertEqual(result.pass_rate_delta, 0.5)
        self.assertEqual(result.capability_usage_rate, 0.5)
        self.assertEqual(result.baseline_cost_usd, 3.0)

    def test_unpaired_and_duplicate_trials_rejected(self):
        baseline = [Trial("a", "1", True, 1.0)]
        with self.assertRaisesRegex(ValueError, "unpaired_trials"):
            compare_ablation(baseline, [Trial("b", "1", True, 1.0)])
        with self.assertRaisesRegex(ValueError, "duplicate_trial"):
            compare_ablation(baseline * 2, baseline)

    def test_bad_values_and_candidate_leakage_rejected(self):
        good = [Trial("a", "1", True, 1.0)]
        for bad in [Trial("a", "1", True, float("nan")), Trial("a", "1", 1, 1.0), Trial("a", "1", True, -1), Trial("a", "1", True, 1.0, True)]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    compare_ablation([bad], good)

    def test_empty_trials_rejected(self):
        with self.assertRaisesRegex(ValueError, "unpaired_trials"):
            compare_ablation([], [])


if __name__ == "__main__":
    unittest.main()
