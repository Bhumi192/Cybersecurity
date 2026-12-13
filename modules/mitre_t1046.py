"""
MITRE ATT&CK T1046 — Network Service Discovery Detection

Technique : T1046  — Network Service Discovery
Tactic    : TA0007 — Discovery

Three detectors run against the live_captures table (populated by the
existing NetworkMonitor). No packets are sent; no connections are blocked.
Detection is purely observational and retrospective.

Detectors
---------
PortScanDetector          — one source contacts many distinct destination ports
HostDiscoveryDetector     — one source contacts many distinct destination IPs
ConnectionFrequencyDetector — one source makes unusually many connections/sec

Severity thresholds (all configurable via keyword args)
--------------------------------------------------------
PortScan
  warning  :  >= 15 distinct ports in the window
  high     :  >= 30 distinct ports
  critical :  >= 50 distinct ports

HostDiscovery
  warning  :  >= 10 distinct destination IPs
  high     :  >= 25 distinct destination IPs
  critical :  >= 50 distinct destination IPs

ConnectionFrequency
  warning  :  >= 50 connections in the window
  high     :  >= 150 connections
  critical :  >= 300 connections

Duplicate suppression
---------------------
Before creating an alert, check_t1046_duplicate() is called with a
5-minute dedup window so the same source / detection_type pair does not
flood the alerts table.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from modules.database import (
    DATABASE_PATH,
    check_t1046_duplicate,
    create_alert,
    get_t1046_stats,
    save_t1046_event,
)

# ---------------------------------------------------------------------------
# MITRE constants
# ---------------------------------------------------------------------------

TECHNIQUE_ID   = "T1046"
TECHNIQUE_NAME = "Network Service Discovery"
TACTIC_ID      = "TA0007"
TACTIC_NAME    = "Discovery"
ALERT_SOURCE   = "mitre_t1046"


# ---------------------------------------------------------------------------
# Result dataclass
# ---------------------------------------------------------------------------

@dataclass
class T1046Finding:
    detection_type:     str                    # 'PortScan' | 'HostDiscovery' | 'ConnectionFrequency'
    technique_id:       str    = TECHNIQUE_ID
    tactic_id:          str    = TACTIC_ID
    severity:           str    = "warning"
    src_ip:             str    = ""
    dst_ips:            list[str] = field(default_factory=list)
    dst_ports:          list[int] = field(default_factory=list)
    protocol:           str    = ""
    connection_count:   int    = 0
    time_window_seconds: int   = 60
    first_seen:         str    = ""
    last_seen:          str    = ""
    evidence_summary:   str    = ""
    reason:             str    = ""

    def to_dict(self) -> dict:
        return {
            "detection_type":      self.detection_type,
            "technique_id":        self.technique_id,
            "technique_name":      TECHNIQUE_NAME,
            "tactic_id":           self.tactic_id,
            "tactic_name":         TACTIC_NAME,
            "severity":            self.severity,
            "src_ip":              self.src_ip,
            "dst_ips":             self.dst_ips,
            "dst_ports":           self.dst_ports,
            "protocol":            self.protocol,
            "connection_count":    self.connection_count,
            "time_window_seconds": self.time_window_seconds,
            "first_seen":          self.first_seen,
            "last_seen":           self.last_seen,
            "evidence_summary":    self.evidence_summary,
            "reason":              self.reason,
        }


# ---------------------------------------------------------------------------
# Shared helper — query live_captures with a time window
# ---------------------------------------------------------------------------

def _query_live_captures(
    database_path: Path,
    window_seconds: int,
    extra_where: str = "",
    params: tuple = (),
) -> list[dict]:
    """Return rows from live_captures within the last window_seconds."""
    conn = sqlite3.connect(str(database_path), timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            f"""
            SELECT src_ip, dst_ip, src_port, dst_port, protocol,
                   timestamp, packet_count
            FROM live_captures
            WHERE src_ip IS NOT NULL
              AND timestamp >= DATETIME('now', '-{window_seconds} seconds')
              {extra_where}
            ORDER BY src_ip, timestamp
            """,
            params,
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Detector 1 — Port Scan
# ---------------------------------------------------------------------------

class PortScanDetector:
    """
    Identify one source IP contacting many distinct destination ports
    within a configurable time window.

    Data source : live_captures (src_ip, dst_ip, dst_port, protocol, timestamp)
    Required fields: src_ip (non-null), dst_port (non-null)
    """

    def __init__(
        self,
        window_seconds: int = 60,
        threshold_warning:  int = 15,
        threshold_high:     int = 30,
        threshold_critical: int = 50,
    ):
        self.window_seconds     = window_seconds
        self.threshold_warning  = threshold_warning
        self.threshold_high     = threshold_high
        self.threshold_critical = threshold_critical

    def _severity(self, port_count: int) -> Optional[str]:
        if port_count >= self.threshold_critical:
            return "critical"
        if port_count >= self.threshold_high:
            return "high"
        if port_count >= self.threshold_warning:
            return "warning"
        return None

    def detect(self, database_path: Path) -> list[T1046Finding]:
        rows = _query_live_captures(
            database_path, self.window_seconds,
            "AND dst_port IS NOT NULL",
        )
        if not rows:
            return []

        # Group by src_ip
        by_src: dict[str, list[dict]] = {}
        for r in rows:
            by_src.setdefault(r["src_ip"], []).append(r)

        findings: list[T1046Finding] = []
        for src_ip, flows in by_src.items():
            if not src_ip:
                continue
            ports    = sorted({f["dst_port"] for f in flows if f["dst_port"]})
            dst_ips  = sorted({f["dst_ip"]   for f in flows if f["dst_ip"]})
            protocol = _majority_protocol(flows)
            port_count = len(ports)
            severity = self._severity(port_count)
            if severity is None:
                continue

            times     = [f["timestamp"] for f in flows if f["timestamp"]]
            first_seen = min(times) if times else ""
            last_seen  = max(times) if times else ""

            evidence = (
                f"Source {src_ip} contacted {port_count} distinct destination ports "
                f"across {len(dst_ips)} host(s) over {self.window_seconds}s. "
                f"Sample ports: {ports[:10]}"
                + (" ..." if len(ports) > 10 else "")
            )
            reason = (
                f"Port scan pattern detected: {port_count} unique ports in "
                f"{self.window_seconds}s window (threshold: {self.threshold_warning}). "
                f"Consistent with MITRE T1046 Network Service Discovery."
            )

            findings.append(T1046Finding(
                detection_type      = "PortScan",
                severity            = severity,
                src_ip              = src_ip,
                dst_ips             = dst_ips,
                dst_ports           = ports,
                protocol            = protocol,
                connection_count    = len(flows),
                time_window_seconds = self.window_seconds,
                first_seen          = first_seen,
                last_seen           = last_seen,
                evidence_summary    = evidence,
                reason              = reason,
            ))

        return findings


# ---------------------------------------------------------------------------
# Detector 2 — Host Discovery
# ---------------------------------------------------------------------------

class HostDiscoveryDetector:
    """
    Identify one source IP contacting many distinct destination IPs
    within a configurable time window.

    Data source : live_captures (src_ip, dst_ip, timestamp)
    Required fields: src_ip (non-null), dst_ip (non-null)
    """

    def __init__(
        self,
        window_seconds: int = 60,
        threshold_warning:  int = 10,
        threshold_high:     int = 25,
        threshold_critical: int = 50,
    ):
        self.window_seconds     = window_seconds
        self.threshold_warning  = threshold_warning
        self.threshold_high     = threshold_high
        self.threshold_critical = threshold_critical

    def _severity(self, host_count: int) -> Optional[str]:
        if host_count >= self.threshold_critical:
            return "critical"
        if host_count >= self.threshold_high:
            return "high"
        if host_count >= self.threshold_warning:
            return "warning"
        return None

    def detect(self, database_path: Path) -> list[T1046Finding]:
        rows = _query_live_captures(
            database_path, self.window_seconds,
            "AND dst_ip IS NOT NULL",
        )
        if not rows:
            return []

        by_src: dict[str, list[dict]] = {}
        for r in rows:
            by_src.setdefault(r["src_ip"], []).append(r)

        findings: list[T1046Finding] = []
        for src_ip, flows in by_src.items():
            if not src_ip:
                continue
            dst_ips    = sorted({f["dst_ip"]   for f in flows if f["dst_ip"]})
            dst_ports  = sorted({f["dst_port"] for f in flows if f["dst_port"]})
            protocol   = _majority_protocol(flows)
            host_count = len(dst_ips)
            severity   = self._severity(host_count)
            if severity is None:
                continue

            times      = [f["timestamp"] for f in flows if f["timestamp"]]
            first_seen = min(times) if times else ""
            last_seen  = max(times) if times else ""

            evidence = (
                f"Source {src_ip} contacted {host_count} distinct destination hosts "
                f"over {self.window_seconds}s. "
                f"Hosts: {dst_ips[:8]}"
                + (" ..." if len(dst_ips) > 8 else "")
            )
            reason = (
                f"Host discovery pattern detected: {host_count} unique destination IPs "
                f"in {self.window_seconds}s window (threshold: {self.threshold_warning}). "
                f"Consistent with MITRE T1046 Network Service Discovery."
            )

            findings.append(T1046Finding(
                detection_type      = "HostDiscovery",
                severity            = severity,
                src_ip              = src_ip,
                dst_ips             = dst_ips,
                dst_ports           = dst_ports,
                protocol            = protocol,
                connection_count    = len(flows),
                time_window_seconds = self.window_seconds,
                first_seen          = first_seen,
                last_seen           = last_seen,
                evidence_summary    = evidence,
                reason              = reason,
            ))

        return findings


# ---------------------------------------------------------------------------
# Detector 3 — Connection Frequency
# ---------------------------------------------------------------------------

class ConnectionFrequencyDetector:
    """
    Detect unusually frequent connection attempts from one source IP
    within a configurable time window.

    Data source : live_captures (src_ip, timestamp)
    Required fields: src_ip (non-null)
    """

    def __init__(
        self,
        window_seconds: int = 60,
        threshold_warning:  int = 50,
        threshold_high:     int = 150,
        threshold_critical: int = 300,
    ):
        self.window_seconds     = window_seconds
        self.threshold_warning  = threshold_warning
        self.threshold_high     = threshold_high
        self.threshold_critical = threshold_critical

    def _severity(self, count: int) -> Optional[str]:
        if count >= self.threshold_critical:
            return "critical"
        if count >= self.threshold_high:
            return "high"
        if count >= self.threshold_warning:
            return "warning"
        return None

    def detect(self, database_path: Path) -> list[T1046Finding]:
        rows = _query_live_captures(database_path, self.window_seconds)
        if not rows:
            return []

        by_src: dict[str, list[dict]] = {}
        for r in rows:
            by_src.setdefault(r["src_ip"], []).append(r)

        findings: list[T1046Finding] = []
        for src_ip, flows in by_src.items():
            if not src_ip:
                continue
            count    = len(flows)
            severity = self._severity(count)
            if severity is None:
                continue

            dst_ips   = sorted({f["dst_ip"]   for f in flows if f["dst_ip"]})
            dst_ports = sorted({f["dst_port"] for f in flows if f["dst_port"]})
            protocol  = _majority_protocol(flows)
            times     = [f["timestamp"] for f in flows if f["timestamp"]]
            first_seen = min(times) if times else ""
            last_seen  = max(times) if times else ""
            rate      = count / self.window_seconds

            evidence = (
                f"Source {src_ip} made {count} connection attempts in "
                f"{self.window_seconds}s ({rate:.1f}/s). "
                f"Contacted {len(dst_ips)} hosts, {len(dst_ports)} ports."
            )
            reason = (
                f"High connection frequency: {count} flows in {self.window_seconds}s "
                f"(threshold: {self.threshold_warning}). "
                f"May indicate automated scanning consistent with MITRE T1046."
            )

            findings.append(T1046Finding(
                detection_type      = "ConnectionFrequency",
                severity            = severity,
                src_ip              = src_ip,
                dst_ips             = dst_ips,
                dst_ports           = dst_ports,
                protocol            = protocol,
                connection_count    = count,
                time_window_seconds = self.window_seconds,
                first_seen          = first_seen,
                last_seen           = last_seen,
                evidence_summary    = evidence,
                reason              = reason,
            ))

        return findings


# ---------------------------------------------------------------------------
# Utility
# ---------------------------------------------------------------------------

def _majority_protocol(flows: list[dict]) -> str:
    """Return the most common protocol in the flow list, or empty string."""
    counts: dict[str, int] = {}
    for f in flows:
        p = f.get("protocol") or ""
        if p:
            counts[p] = counts.get(p, 0) + 1
    return max(counts, key=counts.get) if counts else ""


# ---------------------------------------------------------------------------
# Main entry point: run all detectors and persist findings
# ---------------------------------------------------------------------------

def run_detection(
    database_path: Path = DATABASE_PATH,
    window_seconds: int = 60,
    dedup_minutes: int  = 5,
) -> list[T1046Finding]:
    """
    Run all three T1046 detectors against recent live_captures data.

    For each finding:
    1. Check for a duplicate event from the same src_ip + detection_type
       in the last dedup_minutes (default 5 min).
    2. If not a duplicate, persist to mitre_t1046_events and create an alert.

    Returns the list of new (non-duplicate) findings that were persisted.

    Does NOT block connections, send packets, or modify any captured data.
    """
    detectors = [
        PortScanDetector(window_seconds=window_seconds),
        HostDiscoveryDetector(window_seconds=window_seconds),
        ConnectionFrequencyDetector(window_seconds=window_seconds),
    ]

    new_findings: list[T1046Finding] = []

    for detector in detectors:
        try:
            findings = detector.detect(database_path)
        except Exception as exc:
            # Never let one detector failure stop the others
            continue

        for finding in findings:
            try:
                # Duplicate suppression
                if check_t1046_duplicate(
                    finding.src_ip,
                    finding.detection_type,
                    within_minutes=dedup_minutes,
                    database_path=database_path,
                ):
                    continue

                # Persist the detection event
                event_dict = finding.to_dict()
                event_dict["dst_ips"]   = json.dumps(finding.dst_ips)
                event_dict["dst_ports"] = json.dumps(finding.dst_ports)
                alert_id = _create_t1046_alert(finding, database_path)
                event_dict["alert_id"] = alert_id

                save_t1046_event(event_dict, database_path=database_path)
                new_findings.append(finding)

            except Exception:
                continue

    return new_findings


def _create_t1046_alert(finding: T1046Finding, database_path: Path) -> Optional[int]:
    """Create an alert in the alerts table linked to this T1046 finding."""
    try:
        type_labels = {
            "PortScan":            "Port Scan Detected",
            "HostDiscovery":       "Host Discovery Detected",
            "ConnectionFrequency": "High Connection Frequency Detected",
        }
        title = f"[T1046] {type_labels.get(finding.detection_type, finding.detection_type)}"
        message = (
            f"{finding.reason}\n\n"
            f"Evidence: {finding.evidence_summary}\n\n"
            f"MITRE ATT&CK: {TECHNIQUE_ID} – {TECHNIQUE_NAME} ({TACTIC_ID} – {TACTIC_NAME})"
        )
        return create_alert(
            severity       = finding.severity,
            title          = title,
            message        = message,
            attack_category = finding.detection_type,
            source         = ALERT_SOURCE,
            src_ip         = finding.src_ip,
            dst_ip         = finding.dst_ips[0] if finding.dst_ips else None,
            database_path  = database_path,
        )
    except Exception:
        return None


# ---------------------------------------------------------------------------
# MITRE technique metadata (used by templates and reports)
# ---------------------------------------------------------------------------

TECHNIQUE_INFO = {
    "id":          TECHNIQUE_ID,
    "name":        TECHNIQUE_NAME,
    "tactic_id":   TACTIC_ID,
    "tactic_name": TACTIC_NAME,
    "description": (
        "Adversaries may attempt to get a listing of services running on remote hosts "
        "and local network infrastructure devices, including those that may be vulnerable "
        "to remote software exploitation. Common methods to acquire this information include "
        "port and/or vulnerability scans using tools transmitted over new or existing "
        "command and control channels."
    ),
    "url": "https://attack.mitre.org/techniques/T1046/",
    "detectors": [
        {
            "name":        "PortScanDetector",
            "description": "One source contacts many distinct destination ports within a time window.",
            "thresholds":  {"warning": 15, "high": 30, "critical": 50},
        },
        {
            "name":        "HostDiscoveryDetector",
            "description": "One source contacts many distinct destination IP addresses.",
            "thresholds":  {"warning": 10, "high": 25, "critical": 50},
        },
        {
            "name":        "ConnectionFrequencyDetector",
            "description": "One source makes an unusually large number of connection attempts.",
            "thresholds":  {"warning": 50, "high": 150, "critical": 300},
        },
    ],
    "data_sources": [
        "live_captures table (src_ip, dst_ip, dst_port, protocol, timestamp)",
    ],
    "mitigations": [
        "Implement network segmentation to limit scan visibility.",
        "Use firewall rules to restrict inbound connection attempts.",
        "Monitor for unusual port-scanning activity with IDS/IPS rules.",
        "Alert on rapid connection attempts from single source IPs.",
    ],
    "false_positive_notes": (
        "Network monitoring tools, vulnerability scanners, and backup software can "
        "trigger port-scan or host-discovery alerts. Mark these as False Positive "
        "after investigation if the source is a known legitimate tool."
    ),
}
