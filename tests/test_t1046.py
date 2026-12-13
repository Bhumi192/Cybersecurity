"""
11 test cases for MITRE ATT&CK T1046 — Network Service Discovery Detection.

Tests cover:
  1.  Normal traffic below all thresholds → no detection
  2.  Port scan detected (20 unique ports → 'PortScan' warning)
  3.  Host discovery detected (15 unique destination IPs)
  4.  High connection frequency detected (100 flows in 60 s)
  5.  Evidence fields are fully populated
  6.  MITRE mapping (technique_id=T1046, tactic_id=TA0007)
  7.  Severity levels (warning / high / critical)
  8.  Duplicate suppression (same src_ip + type → only 1 alert in 5 min)
  9.  False-positive status is accepted by update_alert_status
  10. Missing src_ip (NULL) rows are skipped gracefully
  11. generate_summary_report() includes mitre_t1046 section with correct keys
"""

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from datetime import datetime, timezone, timedelta

# Project imports
from modules.database import initialize_database, save_live_flow, get_recent_t1046_events
from modules.database import update_alert_status, create_alert
from modules.mitre_t1046 import (
    PortScanDetector,
    HostDiscoveryDetector,
    ConnectionFrequencyDetector,
    run_detection,
    TECHNIQUE_ID,
    TACTIC_ID,
)
from modules.reports import generate_summary_report


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ts(offset_seconds: int = 0) -> str:
    """UTC ISO timestamp offset by offset_seconds from now."""
    dt = datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _insert_flows(db_path: Path, flows: list[dict]) -> None:
    """Insert a list of flow dicts into live_captures."""
    for f in flows:
        save_live_flow(f, database_path=db_path)


# ---------------------------------------------------------------------------
# Test cases
# ---------------------------------------------------------------------------

class TestT1046Normal(unittest.TestCase):
    """Test 1 — Normal traffic below all thresholds produces no findings."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "test.db"
        initialize_database(self.db_path)

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_normal_traffic_no_detection(self):
        """5 flows to 5 different ports from one IP → below threshold (15) → no finding."""
        flows = [
            {
                "src_ip": "192.168.1.10", "dst_ip": "10.0.0.1",
                "src_port": 50000 + i, "dst_port": 80 + i,
                "protocol": "TCP", "packet_count": 5,
                "predicted_label": "Normal", "confidence": 0.95,
                "timestamp": _ts(-i),
            }
            for i in range(5)
        ]
        _insert_flows(self.db_path, flows)

        detector = PortScanDetector(window_seconds=120)
        findings = detector.detect(self.db_path)
        self.assertEqual(len(findings), 0,
            "5 unique ports should not trigger a port-scan finding (threshold=15)")


class TestT1046PortScan(unittest.TestCase):
    """Test 2 — Port scan detected when 20 unique ports are contacted."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "test.db"
        initialize_database(self.db_path)

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_port_scan_detected(self):
        """20 unique destination ports from one source IP → PortScan warning."""
        flows = [
            {
                "src_ip": "10.1.1.100", "dst_ip": "192.168.1.1",
                "src_port": 60000, "dst_port": 1000 + i,
                "protocol": "TCP", "packet_count": 1,
                "predicted_label": "Normal", "confidence": 0.9,
                "timestamp": _ts(-i),
            }
            for i in range(20)
        ]
        _insert_flows(self.db_path, flows)

        detector = PortScanDetector(window_seconds=120, threshold_warning=15)
        findings = detector.detect(self.db_path)

        self.assertGreaterEqual(len(findings), 1, "Expected at least one PortScan finding")
        f = findings[0]
        self.assertEqual(f.detection_type, "PortScan")
        self.assertEqual(f.src_ip, "10.1.1.100")
        self.assertGreaterEqual(len(f.dst_ports), 20)


class TestT1046HostDiscovery(unittest.TestCase):
    """Test 3 — Host discovery detected when one IP contacts 15 distinct hosts."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "test.db"
        initialize_database(self.db_path)

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_host_discovery_detected(self):
        """One source contacting 15 distinct destination IPs → HostDiscovery finding."""
        flows = [
            {
                "src_ip": "10.2.2.50", "dst_ip": f"192.168.0.{i}",
                "src_port": 60000, "dst_port": 445,
                "protocol": "TCP", "packet_count": 1,
                "predicted_label": "Normal", "confidence": 0.85,
                "timestamp": _ts(-i),
            }
            for i in range(1, 16)
        ]
        _insert_flows(self.db_path, flows)

        detector = HostDiscoveryDetector(window_seconds=120, threshold_warning=10)
        findings = detector.detect(self.db_path)

        self.assertGreaterEqual(len(findings), 1, "Expected at least one HostDiscovery finding")
        f = findings[0]
        self.assertEqual(f.detection_type, "HostDiscovery")
        self.assertEqual(f.src_ip, "10.2.2.50")
        self.assertGreaterEqual(len(f.dst_ips), 15)


class TestT1046ConnectionFrequency(unittest.TestCase):
    """Test 4 — High connection frequency detected (100 flows in 60 s)."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "test.db"
        initialize_database(self.db_path)

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_connection_frequency_detected(self):
        """100 flows from one IP within 60 s → ConnectionFrequency finding."""
        flows = [
            {
                "src_ip": "172.16.0.5", "dst_ip": "10.0.0.1",
                "src_port": 50000 + i, "dst_port": 22,
                "protocol": "TCP", "packet_count": 1,
                "predicted_label": "Normal", "confidence": 0.9,
                "timestamp": _ts(-i % 55),   # all within last 55 seconds
            }
            for i in range(100)
        ]
        _insert_flows(self.db_path, flows)

        detector = ConnectionFrequencyDetector(window_seconds=120, threshold_warning=50)
        findings = detector.detect(self.db_path)

        self.assertGreaterEqual(len(findings), 1, "Expected ConnectionFrequency finding")
        f = findings[0]
        self.assertEqual(f.detection_type, "ConnectionFrequency")
        self.assertGreaterEqual(f.connection_count, 100)


class TestT1046EvidenceFields(unittest.TestCase):
    """Test 5 — Evidence fields (src_ip, dst_ports, protocol, timestamps, count) populated."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "test.db"
        initialize_database(self.db_path)

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_evidence_fields_complete(self):
        """All required evidence fields must be non-empty on a port-scan finding."""
        flows = [
            {
                "src_ip": "10.5.5.5", "dst_ip": "192.168.1.1",
                "src_port": 60000, "dst_port": 100 + i,
                "protocol": "UDP", "packet_count": 1,
                "predicted_label": "Normal", "confidence": 0.9,
                "timestamp": _ts(-i),
            }
            for i in range(20)
        ]
        _insert_flows(self.db_path, flows)

        detector = PortScanDetector(window_seconds=120, threshold_warning=15)
        findings = detector.detect(self.db_path)
        self.assertGreaterEqual(len(findings), 1)

        f = findings[0]
        self.assertTrue(f.src_ip,          "src_ip must be populated")
        self.assertTrue(len(f.dst_ports) > 0, "dst_ports must be populated")
        self.assertEqual(f.protocol, "UDP", "protocol must be populated")
        self.assertTrue(f.first_seen,      "first_seen timestamp must be populated")
        self.assertTrue(f.last_seen,       "last_seen timestamp must be populated")
        self.assertGreater(f.connection_count, 0, "connection_count must be > 0")
        self.assertTrue(f.evidence_summary, "evidence_summary must be non-empty")
        self.assertTrue(f.reason,           "reason must be non-empty")


class TestT1046MitreMapping(unittest.TestCase):
    """Test 6 — All findings map to T1046 / TA0007."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "test.db"
        initialize_database(self.db_path)

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_mitre_technique_mapping(self):
        """Every finding must carry technique_id=T1046 and tactic_id=TA0007."""
        flows = [
            {
                "src_ip": "10.9.9.9", "dst_ip": "192.168.0.1",
                "src_port": 60000, "dst_port": 200 + i,
                "protocol": "TCP", "packet_count": 1,
                "predicted_label": "Normal", "confidence": 0.9,
                "timestamp": _ts(-i),
            }
            for i in range(20)
        ]
        _insert_flows(self.db_path, flows)

        detector = PortScanDetector(window_seconds=120, threshold_warning=15)
        findings = detector.detect(self.db_path)
        self.assertGreaterEqual(len(findings), 1)

        for f in findings:
            self.assertEqual(f.technique_id, "T1046",
                f"technique_id must be T1046, got {f.technique_id}")
            self.assertEqual(f.tactic_id, "TA0007",
                f"tactic_id must be TA0007, got {f.tactic_id}")

        # Also verify module-level constants
        self.assertEqual(TECHNIQUE_ID, "T1046")
        self.assertEqual(TACTIC_ID, "TA0007")


class TestT1046SeverityLevels(unittest.TestCase):
    """Test 7 — Correct severity assigned at warning / high / critical thresholds."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "test.db"
        initialize_database(self.db_path)

    def tearDown(self):
        self._tmpdir.cleanup()

    def _port_scan_flows(self, src_ip: str, num_ports: int) -> list[dict]:
        return [
            {
                "src_ip": src_ip, "dst_ip": "10.0.0.1",
                "src_port": 60000, "dst_port": 3000 + i,
                "protocol": "TCP", "packet_count": 1,
                "predicted_label": "Normal", "confidence": 0.9,
                "timestamp": _ts(-i),
            }
            for i in range(num_ports)
        ]

    def test_warning_severity(self):
        """15 ports → warning severity (15 >= warning=15, < high=30)."""
        _insert_flows(self.db_path, self._port_scan_flows("10.10.1.1", 15))
        detector = PortScanDetector(
            window_seconds=120,
            threshold_warning=15, threshold_high=30, threshold_critical=50
        )
        findings = [f for f in detector.detect(self.db_path) if f.src_ip == "10.10.1.1"]
        self.assertTrue(findings, "Expected a finding")
        self.assertEqual(findings[0].severity, "warning")

    def test_high_severity(self):
        """35 ports → high severity."""
        _insert_flows(self.db_path, self._port_scan_flows("10.10.2.2", 35))
        detector = PortScanDetector(
            window_seconds=120,
            threshold_warning=15, threshold_high=30, threshold_critical=50
        )
        findings = [f for f in detector.detect(self.db_path) if f.src_ip == "10.10.2.2"]
        self.assertTrue(findings, "Expected a finding")
        self.assertEqual(findings[0].severity, "high")

    def test_critical_severity(self):
        """55 ports → critical severity."""
        _insert_flows(self.db_path, self._port_scan_flows("10.10.3.3", 55))
        detector = PortScanDetector(
            window_seconds=120,
            threshold_warning=15, threshold_high=30, threshold_critical=50
        )
        findings = [f for f in detector.detect(self.db_path) if f.src_ip == "10.10.3.3"]
        self.assertTrue(findings, "Expected a finding")
        self.assertEqual(findings[0].severity, "critical")


class TestT1046DuplicateSuppression(unittest.TestCase):
    """Test 8 — Same src_ip + detection_type within 5 min creates only 1 event."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "test.db"
        initialize_database(self.db_path)

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_duplicate_suppression(self):
        """Running detection twice on same scanner → only 1 event persisted."""
        flows = [
            {
                "src_ip": "10.20.20.20", "dst_ip": "192.168.0.1",
                "src_port": 60000, "dst_port": 4000 + i,
                "protocol": "TCP", "packet_count": 1,
                "predicted_label": "Normal", "confidence": 0.9,
                "timestamp": _ts(-i),
            }
            for i in range(20)
        ]
        _insert_flows(self.db_path, flows)

        # First run — should detect and persist
        first_run  = run_detection(database_path=self.db_path, window_seconds=120)
        # Second run — same data, dedup should suppress
        second_run = run_detection(database_path=self.db_path, window_seconds=120)

        # Count persisted events for this IP
        events = get_recent_t1046_events(limit=100, database_path=self.db_path)
        portscan_events = [e for e in events
                           if e["src_ip"] == "10.20.20.20"
                           and e["detection_type"] == "PortScan"]
        self.assertEqual(len(portscan_events), 1,
            f"Expected 1 PortScan event after duplicate suppression, got {len(portscan_events)}")


class TestT1046FalsePositiveStatus(unittest.TestCase):
    """Test 9 — Alert can be marked as false_positive."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "test.db"
        initialize_database(self.db_path)

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_false_positive_status_accepted(self):
        """update_alert_status must accept 'false_positive' without raising."""
        alert_id = create_alert(
            severity="warning",
            title="Test T1046 Alert",
            message="Created in test",
            source="mitre_t1046",
            database_path=self.db_path,
        )
        # Should not raise
        update_alert_status(alert_id, "false_positive", database_path=self.db_path)

        # Verify the status was stored
        conn = sqlite3.connect(str(self.db_path))
        row = conn.execute(
            "SELECT status FROM alerts WHERE id = ?", (alert_id,)
        ).fetchone()
        conn.close()
        self.assertEqual(row[0], "false_positive")


class TestT1046MissingFields(unittest.TestCase):
    """Test 10 — Flows with NULL src_ip are skipped gracefully."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "test.db"
        initialize_database(self.db_path)

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_null_src_ip_skipped(self):
        """Flows with src_ip=None must not cause errors or create findings."""
        # Insert flows with no src_ip
        flows_null = [
            {
                "src_ip": None, "dst_ip": "10.0.0.1",
                "src_port": None, "dst_port": 80 + i,
                "protocol": "TCP", "packet_count": 1,
                "predicted_label": "Normal", "confidence": 0.9,
                "timestamp": _ts(-i),
            }
            for i in range(20)
        ]
        _insert_flows(self.db_path, flows_null)

        # Should run without raising and return no findings
        try:
            detector  = PortScanDetector(window_seconds=120, threshold_warning=15)
            findings  = detector.detect(self.db_path)
            null_findings = [f for f in findings if not f.src_ip]
            self.assertEqual(len(null_findings), 0,
                "Findings with empty src_ip must not be created")
        except Exception as exc:
            self.fail(f"Detector raised an exception on NULL src_ip data: {exc}")


class TestT1046ReportIntegration(unittest.TestCase):
    """Test 11 — generate_summary_report() includes mitre_t1046 section with correct keys."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "test.db"
        initialize_database(self.db_path)

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_report_includes_mitre_section(self):
        """Summary report must contain mitre_t1046 with required keys."""
        report = generate_summary_report(database_path=self.db_path)

        self.assertIn("mitre_t1046", report,
            "Summary report must contain a 'mitre_t1046' key")

        m = report["mitre_t1046"]
        required_keys = [
            "technique_id", "technique_name", "tactic_id", "tactic_name",
            "total_events", "unique_src_ips", "open_alerts",
            "by_type", "by_severity", "recent_events",
        ]
        for key in required_keys:
            self.assertIn(key, m, f"mitre_t1046 section missing key: {key}")

        self.assertEqual(m["technique_id"],   "T1046")
        self.assertEqual(m["technique_name"], "Network Service Discovery")
        self.assertEqual(m["tactic_id"],      "TA0007")
        self.assertEqual(m["tactic_name"],    "Discovery")
        self.assertIsInstance(m["total_events"],  int)
        self.assertIsInstance(m["by_type"],       dict)
        self.assertIsInstance(m["by_severity"],   dict)
        self.assertIsInstance(m["recent_events"], list)


if __name__ == "__main__":
    unittest.main(verbosity=2)
