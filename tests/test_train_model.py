import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from train_model import (
    load_balanced_sample,
    metrics_at_threshold,
    tune_attack_threshold,
)


class ThresholdEvaluationTests(unittest.TestCase):
    def test_threshold_is_tuned_on_attack_f1(self):
        targets = np.array(["Normal", "Attack", "Attack", "Normal"])
        attack_scores = np.array([0.1, 0.4, 0.8, 0.9])

        threshold = tune_attack_threshold(targets, attack_scores)
        tuned_metrics = metrics_at_threshold(
            targets, attack_scores, threshold
        )
        default_metrics = metrics_at_threshold(
            targets, attack_scores, 0.5
        )

        self.assertAlmostEqual(threshold, 0.4)
        self.assertGreater(
            tuned_metrics["attack_f1"], default_metrics["attack_f1"]
        )
        self.assertEqual(
            tuned_metrics["confusion_matrix"],
            [[1, 1], [0, 2]],
        )

    def test_threshold_tuning_requires_both_classes(self):
        with self.assertRaisesRegex(ValueError, "both Normal and Attack"):
            tune_attack_threshold(
                np.array(["Normal", "Normal"]),
                np.array([0.1, 0.2]),
            )

    def test_single_class_file_skips_repeated_header_labels(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            csv_path = Path(temporary_directory) / "normal.csv"
            pd.DataFrame(
                {
                    "Flow Duration": [1, "Flow Duration", 3],
                    " Label": ["BENIGN", "Label", "BENIGN"],
                }
            ).to_csv(csv_path, index=False)

            features, targets = load_balanced_sample(
                csv_path,
                samples_per_class=2,
                require_both_classes=False,
            )

        self.assertEqual(targets.tolist(), ["Normal", "Normal"])
        self.assertEqual(features["flow_duration"].notna().sum(), 2)


if __name__ == "__main__":
    unittest.main()
