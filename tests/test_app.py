import csv
import io
import sqlite3
import tempfile
import unittest
from pathlib import Path

import app as dashboard
from modules.database import (
    get_analysis_metrics,
    initialize_database,
    save_analysis,
)


class TrafficAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "test.sqlite"
        dashboard.app.config.update(
            TESTING=True,
            DATABASE_PATH=self.database_path,
        )
        initialize_database(self.database_path)
        self.client = dashboard.app.test_client()

    def tearDown(self):
        self.temporary_directory.cleanup()

    def make_csv(self, headers, rows):
        stream = io.StringIO()
        writer = csv.writer(stream)
        writer.writerow(headers)
        writer.writerows(rows)
        return io.BytesIO(stream.getvalue().encode("utf-8"))

    def test_analysis_saves_predictions_and_shows_results(self):
        headers = dashboard.MODEL_FEATURE_NAMES + ["Label"]
        rows = [
            ["0"] * len(dashboard.MODEL_FEATURE_NAMES) + ["BENIGN"],
            ["1"] * len(dashboard.MODEL_FEATURE_NAMES) + ["DoS Hulk"],
        ]
        response = self.client.post(
            "/analyze",
            data={
                "traffic_file": (self.make_csv(headers, rows), "sample.csv"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Finished analyzing", response.data)
        connection = sqlite3.connect(self.database_path)
        try:
            session = connection.execute(
                """
                SELECT id, total_records, normal_count, attack_count
                FROM analysis_sessions
                """
            ).fetchone()
            detection_count = connection.execute(
                "SELECT COUNT(*) FROM detections"
            ).fetchone()[0]
        finally:
            connection.close()

        self.assertEqual(session[1], 2)
        self.assertEqual(session[2] + session[3], 2)
        self.assertEqual(detection_count, 2)
        self.assertIn(b"Top feature importance", response.data)

        report_response = self.client.get(f"/analysis/{session[0]}")
        self.assertEqual(report_response.status_code, 200)
        self.assertIn(b"Confusion matrix", report_response.data)
        self.assertIn(b"Attack precision", report_response.data)

        export_response = self.client.get(
            f"/analysis/{session[0]}/export.csv"
        )
        self.assertEqual(export_response.status_code, 200)
        self.assertIn(b"detection_id,timestamp,predicted_label", export_response.data)

    def test_incompatible_csv_is_rejected_without_saving_a_session(self):
        response = self.client.post(
            "/analyze",
            data={
                "traffic_file": (
                    self.make_csv(["not_a_model_feature"], [["1"]]),
                    "wrong.csv",
                ),
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn(b"does not match the loaded model", response.data)
        connection = sqlite3.connect(self.database_path)
        try:
            session_count = connection.execute(
                "SELECT COUNT(*) FROM analysis_sessions"
            ).fetchone()[0]
        finally:
            connection.close()
        self.assertEqual(session_count, 0)

    def test_health_reports_saved_model_metadata(self):
        response = self.client.get("/api/health")

        self.assertEqual(response.status_code, 200)
        health = response.get_json()
        self.assertEqual(health["model_name"], dashboard.MODEL_NAME)
        self.assertEqual(
            health["attack_threshold"],
            dashboard.ATTACK_THRESHOLD,
        )

    def test_database_open_error_is_reported_on_the_dashboard(self):
        dashboard.app.config["DATABASE_PATH"] = Path(
            self.temporary_directory.name
        )
        headers = dashboard.MODEL_FEATURE_NAMES
        rows = [["0"] * len(headers)]
        response = self.client.post(
            "/analyze",
            data={
                "traffic_file": (
                    self.make_csv(headers, rows),
                    "sample.csv",
                ),
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 500)
        self.assertIn(b"SQLite could not open the project database", response.data)
        health_response = self.client.get("/api/health")
        self.assertEqual(health_response.status_code, 503)
        self.assertIn(b'"database_ready":false', health_response.data)

    def test_metrics_use_ground_truth_and_handle_unlabeled_rows(self):
        session_id = save_analysis(
            "labelled.csv",
            [[
                ("Attack", "Attack", "DoS", 0.9),
                ("Normal", "Attack", "DoS", 0.8),
                ("Attack", "Normal", None, 0.7),
                ("Normal", "Normal", None, 0.9),
            ]],
            database_path=self.database_path,
        )
        metrics = get_analysis_metrics(
            session_id, database_path=self.database_path
        )

        self.assertEqual(metrics["labeled_count"], 4)
        self.assertEqual(
            metrics["confusion"],
            {
                "true_attack": 1,
                "missed_attack": 1,
                "false_alarm": 1,
                "correct_normal": 1,
            },
        )
        self.assertEqual(metrics["accuracy"], 0.5)
        self.assertEqual(metrics["precision"], 0.5)
        self.assertEqual(metrics["recall"], 0.5)
        self.assertEqual(metrics["f1_score"], 0.5)

        unlabeled_session_id = save_analysis(
            "unlabeled.csv",
            [[("Normal", None, None, 0.8)]],
            database_path=self.database_path,
        )
        unlabeled_metrics = get_analysis_metrics(
            unlabeled_session_id, database_path=self.database_path
        )
        self.assertEqual(unlabeled_metrics["labeled_count"], 0)
        self.assertEqual(unlabeled_metrics["unlabeled_count"], 1)
        self.assertIsNone(unlabeled_metrics["accuracy"])


if __name__ == "__main__":
    unittest.main()
