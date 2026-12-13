"""SQLite storage helpers for intrusion analysis, live monitoring, alerts, and reports."""

import json
import math
import sqlite3
from contextlib import contextmanager
from numbers import Real
from pathlib import Path


PROJECT_FOLDER = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_FOLDER / "database" / "intrusion_detection.db"

_CREATE_TABLES = """
CREATE TABLE IF NOT EXISTS analysis_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    filename TEXT NOT NULL,
    total_records INTEGER NOT NULL CHECK (total_records >= 0),
    normal_count INTEGER NOT NULL CHECK (normal_count >= 0),
    attack_count INTEGER NOT NULL CHECK (attack_count >= 0)
);

CREATE TABLE IF NOT EXISTS detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    predicted_label TEXT NOT NULL,
    actual_label TEXT,
    attack_category TEXT,
    confidence REAL CHECK (confidence IS NULL OR confidence BETWEEN 0.0 AND 1.0),
    analysis_session_id INTEGER,
    FOREIGN KEY (analysis_session_id)
        REFERENCES analysis_sessions (id)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    severity TEXT NOT NULL DEFAULT 'warning',
    title TEXT NOT NULL DEFAULT 'Attack Detected',
    message TEXT,
    attack_category TEXT,
    source TEXT NOT NULL DEFAULT 'csv',
    related_detection_id INTEGER,
    status TEXT NOT NULL DEFAULT 'open',
    src_ip TEXT,
    dst_ip TEXT,
    analyst_notes TEXT,
    resolved_at TEXT,
    investigating_at TEXT,
    FOREIGN KEY (related_detection_id)
        REFERENCES detections (id)
        ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS live_captures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    src_ip TEXT,
    dst_ip TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    protocol TEXT,
    packet_count INTEGER DEFAULT 0,
    duration_us REAL DEFAULT 0,
    predicted_label TEXT NOT NULL,
    confidence REAL CHECK (confidence IS NULL OR confidence BETWEEN 0.0 AND 1.0),
    attack_score REAL,
    interface TEXT
);

CREATE TABLE IF NOT EXISTS traffic_stats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    window_seconds INTEGER NOT NULL DEFAULT 60,
    total_flows INTEGER NOT NULL DEFAULT 0,
    attack_flows INTEGER NOT NULL DEFAULT 0,
    normal_flows INTEGER NOT NULL DEFAULT 0,
    tcp_flows INTEGER NOT NULL DEFAULT 0,
    udp_flows INTEGER NOT NULL DEFAULT 0,
    icmp_flows INTEGER NOT NULL DEFAULT 0,
    other_flows INTEGER NOT NULL DEFAULT 0,
    interface TEXT
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    title TEXT NOT NULL,
    report_type TEXT NOT NULL DEFAULT 'summary',
    content_json TEXT NOT NULL,
    generated_by TEXT NOT NULL DEFAULT 'system'
);

CREATE TABLE IF NOT EXISTS mitre_t1046_events (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp        TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    detection_type   TEXT NOT NULL,
    technique_id     TEXT NOT NULL DEFAULT 'T1046',
    tactic_id        TEXT NOT NULL DEFAULT 'TA0007',
    severity         TEXT NOT NULL,
    src_ip           TEXT NOT NULL,
    dst_ips          TEXT,
    dst_ports        TEXT,
    protocol         TEXT,
    connection_count INTEGER NOT NULL DEFAULT 0,
    time_window_sec  INTEGER NOT NULL DEFAULT 60,
    first_seen       TEXT,
    last_seen        TEXT,
    evidence_summary TEXT,
    alert_id         INTEGER,
    FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_analysis_sessions_timestamp
    ON analysis_sessions (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_detections_session
    ON detections (analysis_session_id);
CREATE INDEX IF NOT EXISTS idx_detections_label
    ON detections (predicted_label);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp
    ON alerts (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status
    ON alerts (status);
CREATE INDEX IF NOT EXISTS idx_live_captures_timestamp
    ON live_captures (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_live_captures_label
    ON live_captures (predicted_label);
CREATE INDEX IF NOT EXISTS idx_traffic_stats_timestamp
    ON traffic_stats (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_reports_timestamp
    ON reports (timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_t1046_timestamp
    ON mitre_t1046_events (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_t1046_src_ip
    ON mitre_t1046_events (src_ip);
CREATE INDEX IF NOT EXISTS idx_t1046_type
    ON mitre_t1046_events (detection_type);
"""


@contextmanager
def _connection(database_path):
    """Open and always close a SQLite connection with foreign keys enabled."""
    connection = sqlite3.connect(str(database_path), timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        yield connection
        connection.commit()
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def _require_text(value, field_name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")


def _require_optional_text(value, field_name):
    if value is not None and not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string or None.")


def _require_non_negative_integer(value, field_name):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer.")


def _require_positive_integer(value, field_name):
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{field_name} must be a positive integer.")


def _require_limit(limit):
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("limit must be a positive integer.")


# ---------------------------------------------------------------------------
# Database initialisation
# ---------------------------------------------------------------------------

def initialize_database(database_path=DATABASE_PATH):
    """Create the database folder and all tables if they do not already exist. Migrates existing DBs."""
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with _connection(path) as connection:
        connection.executescript(_CREATE_TABLES)
        # Migrate existing alerts table — safely add new columns if absent
        existing_cols = {
            row[1]
            for row in connection.execute("PRAGMA table_info(alerts)").fetchall()
        }
        migrations = {
            "src_ip":           "ALTER TABLE alerts ADD COLUMN src_ip TEXT",
            "dst_ip":           "ALTER TABLE alerts ADD COLUMN dst_ip TEXT",
            "analyst_notes":    "ALTER TABLE alerts ADD COLUMN analyst_notes TEXT",
            "resolved_at":      "ALTER TABLE alerts ADD COLUMN resolved_at TEXT",
            "investigating_at": "ALTER TABLE alerts ADD COLUMN investigating_at TEXT",
            "source":           "ALTER TABLE alerts ADD COLUMN source TEXT NOT NULL DEFAULT 'csv'",
            "title":            "ALTER TABLE alerts ADD COLUMN title TEXT NOT NULL DEFAULT 'Attack Detected'",
            "message":          "ALTER TABLE alerts ADD COLUMN message TEXT",
        }
        for col, sql in migrations.items():
            if col not in existing_cols:
                connection.execute(sql)
        # Migrate mitre_t1046_events into older databases that pre-date it.
        # _CREATE_TABLES already has CREATE TABLE IF NOT EXISTS, so the
        # executescript call above handles brand-new databases. For older
        # ones we rely on SQLite ignoring "already exists" via IF NOT EXISTS.
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS mitre_t1046_events (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp        TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                detection_type   TEXT NOT NULL,
                technique_id     TEXT NOT NULL DEFAULT 'T1046',
                tactic_id        TEXT NOT NULL DEFAULT 'TA0007',
                severity         TEXT NOT NULL,
                src_ip           TEXT NOT NULL,
                dst_ips          TEXT,
                dst_ports        TEXT,
                protocol         TEXT,
                connection_count INTEGER NOT NULL DEFAULT 0,
                time_window_sec  INTEGER NOT NULL DEFAULT 60,
                first_seen       TEXT,
                last_seen        TEXT,
                evidence_summary TEXT,
                alert_id         INTEGER,
                FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE SET NULL
            );
            CREATE INDEX IF NOT EXISTS idx_t1046_timestamp
                ON mitre_t1046_events (timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_t1046_src_ip
                ON mitre_t1046_events (src_ip);
            CREATE INDEX IF NOT EXISTS idx_t1046_type
                ON mitre_t1046_events (detection_type);
            """
        )
    return path


# ---------------------------------------------------------------------------
# Analysis sessions & detections
# ---------------------------------------------------------------------------

def insert_analysis_session(
    filename, total_records, normal_count, attack_count,
    *, timestamp=None, database_path=DATABASE_PATH,
):
    _require_text(filename, "filename")
    _require_non_negative_integer(total_records, "total_records")
    _require_non_negative_integer(normal_count, "normal_count")
    _require_non_negative_integer(attack_count, "attack_count")
    _require_optional_text(timestamp, "timestamp")
    with _connection(database_path) as connection:
        cursor = connection.execute(
            """
            INSERT INTO analysis_sessions
                (timestamp, filename, total_records, normal_count, attack_count)
            VALUES (COALESCE(?, CURRENT_TIMESTAMP), ?, ?, ?, ?)
            """,
            (timestamp, filename, total_records, normal_count, attack_count),
        )
        return cursor.lastrowid


def insert_detection(
    predicted_label, actual_label=None, attack_category=None,
    confidence=None, analysis_session_id=None,
    *, timestamp=None, database_path=DATABASE_PATH,
):
    _require_text(predicted_label, "predicted_label")
    _require_optional_text(actual_label, "actual_label")
    _require_optional_text(attack_category, "attack_category")
    _require_optional_text(timestamp, "timestamp")
    if analysis_session_id is not None:
        _require_positive_integer(analysis_session_id, "analysis_session_id")
    if confidence is not None:
        if (
            isinstance(confidence, bool)
            or not isinstance(confidence, Real)
            or not math.isfinite(confidence)
            or not 0.0 <= confidence <= 1.0
        ):
            raise ValueError("confidence must be a number between 0 and 1.")
    with _connection(database_path) as connection:
        cursor = connection.execute(
            """
            INSERT INTO detections
                (timestamp, predicted_label, actual_label, attack_category,
                 confidence, analysis_session_id)
            VALUES (COALESCE(?, CURRENT_TIMESTAMP), ?, ?, ?, ?, ?)
            """,
            (timestamp, predicted_label, actual_label, attack_category,
             confidence, analysis_session_id),
        )
        return cursor.lastrowid


def get_analysis_history(limit=20, *, database_path=DATABASE_PATH):
    _require_limit(limit)
    with _connection(database_path) as connection:
        rows = connection.execute(
            """
            SELECT id, timestamp, filename, total_records, normal_count, attack_count
            FROM analysis_sessions
            ORDER BY timestamp DESC, id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_analysis_session(session_id, *, database_path=DATABASE_PATH):
    _require_positive_integer(session_id, "session_id")
    with _connection(database_path) as connection:
        row = connection.execute(
            """
            SELECT id, timestamp, filename, total_records, normal_count, attack_count
            FROM analysis_sessions WHERE id = ?
            """,
            (session_id,),
        ).fetchone()
    return dict(row) if row is not None else None


def get_analysis_metrics(session_id, *, database_path=DATABASE_PATH):
    """Calculate accuracy/precision/recall/F1 from stored ground-truth labels."""
    _require_positive_integer(session_id, "session_id")
    with _connection(database_path) as connection:
        rows = connection.execute(
            """
            SELECT actual_label, predicted_label, COUNT(*) AS row_count
            FROM detections
            WHERE analysis_session_id = ?
            GROUP BY actual_label, predicted_label
            """,
            (session_id,),
        ).fetchall()

    confusion = {"true_attack": 0, "missed_attack": 0, "false_alarm": 0, "correct_normal": 0}
    labeled_count = 0
    for row in rows:
        actual = row["actual_label"]
        predicted = row["predicted_label"]
        count = row["row_count"]
        if actual == "Attack":
            labeled_count += count
            if predicted == "Attack":
                confusion["true_attack"] += count
            elif predicted == "Normal":
                confusion["missed_attack"] += count
        elif actual == "Normal":
            labeled_count += count
            if predicted == "Attack":
                confusion["false_alarm"] += count
            elif predicted == "Normal":
                confusion["correct_normal"] += count

    ta = confusion["true_attack"]
    ma = confusion["missed_attack"]
    fa = confusion["false_alarm"]
    cn = confusion["correct_normal"]
    accuracy = (ta + cn) / labeled_count if labeled_count else None
    precision = ta / (ta + fa) if ta + fa else None
    recall = ta / (ta + ma) if ta + ma else None
    f1_score = (
        2 * precision * recall / (precision + recall)
        if precision is not None and recall is not None and precision + recall
        else None
    )
    return {
        "labeled_count": labeled_count,
        "unlabeled_count": sum(row["row_count"] for row in rows) - labeled_count,
        "confusion": confusion,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1_score": f1_score,
    }


def get_attack_category_breakdown(session_id, *, database_path=DATABASE_PATH):
    """Return per-category counts for one analysis session."""
    _require_positive_integer(session_id, "session_id")
    with _connection(database_path) as connection:
        rows = connection.execute(
            """
            SELECT COALESCE(attack_category, 'Unknown') AS category,
                   COUNT(*) AS total
            FROM detections
            WHERE analysis_session_id = ? AND predicted_label = 'Attack'
            GROUP BY attack_category
            ORDER BY total DESC
            """,
            (session_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_recent_detections(limit=20, *, database_path=DATABASE_PATH):
    _require_limit(limit)
    with _connection(database_path) as connection:
        rows = connection.execute(
            """
            SELECT d.id, d.timestamp, d.predicted_label, d.actual_label,
                   d.attack_category, d.confidence, s.filename
            FROM detections AS d
            LEFT JOIN analysis_sessions AS s ON s.id = d.analysis_session_id
            ORDER BY d.id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def iter_analysis_detections(session_id, *, database_path=DATABASE_PATH):
    _require_positive_integer(session_id, "session_id")
    connection = sqlite3.connect(str(database_path), timeout=10)
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(
            """
            SELECT id, timestamp, predicted_label, actual_label,
                   attack_category, confidence
            FROM detections
            WHERE analysis_session_id = ?
            ORDER BY id
            """,
            (session_id,),
        )
        for row in rows:
            yield dict(row)
    finally:
        connection.close()


def save_analysis(filename, prediction_chunks, *, database_path=DATABASE_PATH):
    """Store a streamed analysis and its predictions as one atomic transaction."""
    _require_text(filename, "filename")
    total_records = normal_count = attack_count = 0
    category_counts: dict[str, int] = {}

    with _connection(database_path) as connection:
        cursor = connection.execute(
            "INSERT INTO analysis_sessions (filename, total_records, normal_count, attack_count) VALUES (?, 0, 0, 0)",
            (filename,),
        )
        session_id = cursor.lastrowid

        for prediction_chunk in prediction_chunks:
            detections = []
            for prediction in prediction_chunk:
                predicted_label, actual_label, attack_category, confidence = prediction
                _require_text(predicted_label, "predicted_label")
                _require_optional_text(actual_label, "actual_label")
                _require_optional_text(attack_category, "attack_category")
                if confidence is not None and (
                    isinstance(confidence, bool)
                    or not isinstance(confidence, Real)
                    or not math.isfinite(confidence)
                    or not 0.0 <= confidence <= 1.0
                ):
                    raise ValueError("confidence must be a number between 0 and 1.")
                detections.append(
                    (predicted_label, actual_label, attack_category, confidence, session_id)
                )
                total_records += 1
                if predicted_label == "Attack":
                    attack_count += 1
                    cat = attack_category or "Unknown"
                    category_counts[cat] = category_counts.get(cat, 0) + 1
                elif predicted_label == "Normal":
                    normal_count += 1
                else:
                    raise ValueError("predicted_label must be 'Attack' or 'Normal'.")

            connection.executemany(
                """
                INSERT INTO detections
                    (predicted_label, actual_label, attack_category, confidence, analysis_session_id)
                VALUES (?, ?, ?, ?, ?)
                """,
                detections,
            )

        if total_records == 0:
            raise ValueError("The CSV contains no traffic rows to analyze.")

        connection.execute(
            "UPDATE analysis_sessions SET total_records=?, normal_count=?, attack_count=? WHERE id=?",
            (total_records, normal_count, attack_count, session_id),
        )

        if attack_count:
            # Determine severity from attack volume ratio
            ratio = attack_count / total_records
            severity = "critical" if ratio > 0.5 else "high" if ratio > 0.2 else "warning"
            top_category = max(category_counts, key=category_counts.get) if category_counts else "Unknown"
            message = (
                f"{attack_count:,} attack flows detected in {filename} "
                f"({ratio * 100:.1f}% of traffic). "
                f"Dominant category: {top_category}."
            )
            first_attack = connection.execute(
                "SELECT id FROM detections WHERE analysis_session_id=? AND predicted_label='Attack' ORDER BY id LIMIT 1",
                (session_id,),
            ).fetchone()
            connection.execute(
                """
                INSERT INTO alerts (severity, title, message, attack_category, source, related_detection_id, status)
                VALUES (?, 'Attack Traffic Detected', ?, ?, 'csv', ?, 'open')
                """,
                (severity, message, top_category, first_attack["id"] if first_attack else None),
            )
    return session_id


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------

def create_alert(
    severity, title="Alert", message=None, attack_category=None,
    source="system", related_detection_id=None, status="open",
    src_ip=None, dst_ip=None,
    *, timestamp=None, database_path=DATABASE_PATH,
):
    """Save an alert with optional IP context. Returns the new alert id."""
    _require_text(severity, "severity")
    _require_text(title, "title")
    _require_optional_text(message, "message")
    _require_optional_text(attack_category, "attack_category")
    _require_text(status, "status")
    _require_optional_text(timestamp, "timestamp")
    _require_optional_text(src_ip, "src_ip")
    _require_optional_text(dst_ip, "dst_ip")
    if related_detection_id is not None:
        _require_positive_integer(related_detection_id, "related_detection_id")
    with _connection(database_path) as connection:
        cursor = connection.execute(
            """
            INSERT INTO alerts
                (timestamp, severity, title, message, attack_category,
                 source, related_detection_id, status, src_ip, dst_ip)
            VALUES (COALESCE(?, CURRENT_TIMESTAMP), ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (timestamp, severity, title, message, attack_category,
             source, related_detection_id, status, src_ip, dst_ip),
        )
        return cursor.lastrowid


def get_recent_alerts(limit=20, *, status_filter=None, database_path=DATABASE_PATH):
    """Return recent alerts with all columns including IPs and analyst notes."""
    _require_limit(limit)
    with _connection(database_path) as connection:
        if status_filter:
            rows = connection.execute(
                """
                SELECT id, timestamp, severity, title, message, attack_category,
                       source, related_detection_id, status,
                       src_ip, dst_ip, analyst_notes, resolved_at, investigating_at
                FROM alerts WHERE status = ?
                ORDER BY timestamp DESC, id DESC LIMIT ?
                """,
                (status_filter, limit),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT id, timestamp, severity, title, message, attack_category,
                       source, related_detection_id, status,
                       src_ip, dst_ip, analyst_notes, resolved_at, investigating_at
                FROM alerts
                ORDER BY timestamp DESC, id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
    return [dict(row) for row in rows]


def get_alert(alert_id, *, database_path=DATABASE_PATH):
    """Return one alert with all columns, or None."""
    _require_positive_integer(alert_id, "alert_id")
    with _connection(database_path) as connection:
        row = connection.execute(
            """
            SELECT id, timestamp, severity, title, message, attack_category,
                   source, related_detection_id, status,
                   src_ip, dst_ip, analyst_notes, resolved_at, investigating_at
            FROM alerts WHERE id = ?
            """,
            (alert_id,),
        ).fetchone()
    return dict(row) if row else None


def update_alert_status(alert_id, status, *, database_path=DATABASE_PATH):
    """Set the status of an alert and record the transition timestamp."""
    _require_positive_integer(alert_id, "alert_id")
    _require_text(status, "status")
    valid = {"open", "investigating", "resolved", "false_positive"}
    if status not in valid:
        raise ValueError(f"status must be one of: {', '.join(sorted(valid))}")
    with _connection(database_path) as connection:
        if status == "investigating":
            connection.execute(
                "UPDATE alerts SET status = ?, investigating_at = CURRENT_TIMESTAMP WHERE id = ?",
                (status, alert_id),
            )
        elif status == "resolved":
            connection.execute(
                "UPDATE alerts SET status = ?, resolved_at = CURRENT_TIMESTAMP WHERE id = ?",
                (status, alert_id),
            )
        else:
            connection.execute(
                "UPDATE alerts SET status = ? WHERE id = ?",
                (status, alert_id),
            )


def update_alert_notes(alert_id, notes, *, database_path=DATABASE_PATH):
    """Save or update analyst notes on an alert."""
    _require_positive_integer(alert_id, "alert_id")
    _require_optional_text(notes, "notes")
    with _connection(database_path) as connection:
        connection.execute(
            "UPDATE alerts SET analyst_notes = ? WHERE id = ?",
            (notes, alert_id),
        )


def get_alert_counts(*, database_path=DATABASE_PATH):
    """Return counts grouped by status and severity for dashboard badges."""
    with _connection(database_path) as connection:
        rows = connection.execute(
            "SELECT severity, status, COUNT(*) AS cnt FROM alerts GROUP BY severity, status"
        ).fetchall()
    counts = {"open": 0, "investigating": 0, "resolved": 0, "false_positive": 0, "critical": 0, "high": 0, "warning": 0}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + row["cnt"]
        counts[row["severity"]] = counts.get(row["severity"], 0) + row["cnt"]
    return counts


# ---------------------------------------------------------------------------
# Live capture storage
# ---------------------------------------------------------------------------

def save_live_flow(flow_dict, *, interface=None, database_path=DATABASE_PATH):
    """Persist one classified live flow to the live_captures table."""
    with _connection(database_path) as connection:
        cursor = connection.execute(
            """
            INSERT INTO live_captures
                (timestamp, src_ip, dst_ip, src_port, dst_port, protocol,
                 packet_count, duration_us, predicted_label, confidence,
                 attack_score, interface)
            VALUES (COALESCE(?, CURRENT_TIMESTAMP), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                flow_dict.get("timestamp"),
                flow_dict.get("src_ip"),
                flow_dict.get("dst_ip"),
                flow_dict.get("src_port"),
                flow_dict.get("dst_port"),
                flow_dict.get("protocol"),
                flow_dict.get("packet_count", 0),
                flow_dict.get("duration_us", 0),
                flow_dict.get("predicted_label", "Normal"),
                flow_dict.get("confidence"),
                flow_dict.get("attack_score"),
                interface,
            ),
        )
        return cursor.lastrowid


def get_recent_live_flows(limit=50, *, database_path=DATABASE_PATH):
    _require_limit(limit)
    with _connection(database_path) as connection:
        rows = connection.execute(
            """
            SELECT id, timestamp, src_ip, dst_ip, src_port, dst_port, protocol,
                   packet_count, duration_us, predicted_label, confidence, attack_score, interface
            FROM live_captures
            ORDER BY id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_live_traffic_summary(minutes=5, *, database_path=DATABASE_PATH):
    """Return aggregate counts for flows captured in the last N minutes."""
    with _connection(database_path) as connection:
        row = connection.execute(
            """
            SELECT
                COUNT(*) AS total,
                COALESCE(SUM(CASE WHEN predicted_label = 'Attack' THEN 1 ELSE 0 END), 0) AS attacks,
                COALESCE(SUM(CASE WHEN predicted_label = 'Normal' THEN 1 ELSE 0 END), 0) AS normal,
                COALESCE(SUM(CASE WHEN protocol = 'TCP'  THEN 1 ELSE 0 END), 0) AS tcp,
                COALESCE(SUM(CASE WHEN protocol = 'UDP'  THEN 1 ELSE 0 END), 0) AS udp,
                COALESCE(SUM(CASE WHEN protocol = 'ICMP' THEN 1 ELSE 0 END), 0) AS icmp
            FROM live_captures
            WHERE timestamp >= DATETIME('now', ? || ' minutes')
            """,
            (f"-{minutes}",),
        ).fetchone()
    if not row:
        return {"total": 0, "attacks": 0, "normal": 0, "tcp": 0, "udp": 0, "icmp": 0}
    # Ensure no None values slip through (defensive against older SQLite versions)
    result = dict(row)
    for key in ("total", "attacks", "normal", "tcp", "udp", "icmp"):
        if result.get(key) is None:
            result[key] = 0
    return result


def save_traffic_stats(stats_dict, *, database_path=DATABASE_PATH):
    """Persist an aggregated traffic stats snapshot."""
    with _connection(database_path) as connection:
        cursor = connection.execute(
            """
            INSERT INTO traffic_stats
                (window_seconds, total_flows, attack_flows, normal_flows,
                 tcp_flows, udp_flows, icmp_flows, other_flows, interface)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                stats_dict.get("window_seconds", 60),
                stats_dict.get("total_flows", 0),
                stats_dict.get("attack_flows", 0),
                stats_dict.get("normal_flows", 0),
                stats_dict.get("tcp_flows", 0),
                stats_dict.get("udp_flows", 0),
                stats_dict.get("icmp_flows", 0),
                stats_dict.get("other_flows", 0),
                stats_dict.get("interface"),
            ),
        )
        return cursor.lastrowid


def get_traffic_stats_history(limit=60, *, database_path=DATABASE_PATH):
    _require_limit(limit)
    with _connection(database_path) as connection:
        rows = connection.execute(
            """
            SELECT id, timestamp, window_seconds, total_flows, attack_flows,
                   normal_flows, tcp_flows, udp_flows, icmp_flows, other_flows, interface
            FROM traffic_stats
            ORDER BY timestamp DESC, id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

def save_report(title, report_type, content, *, generated_by="system", database_path=DATABASE_PATH):
    """Persist a generated security report as JSON."""
    _require_text(title, "title")
    _require_text(report_type, "report_type")
    if isinstance(content, (dict, list)):
        content_json = json.dumps(content, default=str)
    else:
        content_json = str(content)
    with _connection(database_path) as connection:
        cursor = connection.execute(
            """
            INSERT INTO reports (title, report_type, content_json, generated_by)
            VALUES (?, ?, ?, ?)
            """,
            (title, report_type, content_json, generated_by),
        )
        return cursor.lastrowid


def get_report(report_id, *, database_path=DATABASE_PATH):
    _require_positive_integer(report_id, "report_id")
    with _connection(database_path) as connection:
        row = connection.execute(
            "SELECT id, timestamp, title, report_type, content_json, generated_by FROM reports WHERE id = ?",
            (report_id,),
        ).fetchone()
    if row is None:
        return None
    result = dict(row)
    try:
        result["content"] = json.loads(result["content_json"])
    except (json.JSONDecodeError, TypeError):
        result["content"] = {}
    return result


def get_report_history(limit=20, *, database_path=DATABASE_PATH):
    _require_limit(limit)
    with _connection(database_path) as connection:
        rows = connection.execute(
            """
            SELECT id, timestamp, title, report_type, generated_by
            FROM reports
            ORDER BY timestamp DESC, id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


# ---------------------------------------------------------------------------
# Dashboard overview aggregates
# ---------------------------------------------------------------------------

def get_dashboard_summary(*, database_path=DATABASE_PATH):
    """Return aggregate counts for the main dashboard overview cards."""
    with _connection(database_path) as connection:
        sessions = connection.execute(
            "SELECT COUNT(*) AS cnt FROM analysis_sessions"
        ).fetchone()["cnt"]
        total_detections = connection.execute(
            "SELECT COUNT(*) AS cnt FROM detections"
        ).fetchone()["cnt"]
        total_attacks = connection.execute(
            "SELECT COUNT(*) AS cnt FROM detections WHERE predicted_label = 'Attack'"
        ).fetchone()["cnt"]
        open_alerts = connection.execute(
            "SELECT COUNT(*) AS cnt FROM alerts WHERE status = 'open'"
        ).fetchone()["cnt"]
        live_flows = connection.execute(
            "SELECT COUNT(*) AS cnt FROM live_captures"
        ).fetchone()["cnt"]
        live_attacks = connection.execute(
            "SELECT COUNT(*) AS cnt FROM live_captures WHERE predicted_label = 'Attack'"
        ).fetchone()["cnt"]
        # Category breakdown across all detections
        cat_rows = connection.execute(
            """
            SELECT COALESCE(attack_category, 'Unknown') AS category,
                   COUNT(*) AS total
            FROM detections
            WHERE predicted_label = 'Attack'
            GROUP BY attack_category
            ORDER BY total DESC
            LIMIT 7
            """
        ).fetchall()
    return {
        "analysis_sessions": sessions,
        "total_detections": total_detections,
        "total_attacks": total_attacks,
        "total_normal": total_detections - total_attacks,
        "open_alerts": open_alerts,
        "live_flows": live_flows,
        "live_attacks": live_attacks,
        "category_breakdown": [dict(r) for r in cat_rows],
    }


def get_detection_history(
    limit=100, *, label_filter=None, category_filter=None, database_path=DATABASE_PATH
):
    """Return detections with optional filtering for the history page."""
    _require_limit(limit)
    wheres = []
    params = []
    if label_filter:
        wheres.append("d.predicted_label = ?")
        params.append(label_filter)
    if category_filter:
        wheres.append("d.attack_category = ?")
        params.append(category_filter)
    where_clause = ("WHERE " + " AND ".join(wheres)) if wheres else ""
    params.append(limit)
    with _connection(database_path) as connection:
        rows = connection.execute(
            f"""
            SELECT d.id, d.timestamp, d.predicted_label, d.actual_label,
                   d.attack_category, d.confidence, s.filename,
                   d.analysis_session_id
            FROM detections AS d
            LEFT JOIN analysis_sessions AS s ON s.id = d.analysis_session_id
            {where_clause}
            ORDER BY d.id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()
    return [dict(row) for row in rows]


def get_traffic_protocol_breakdown(*, database_path=DATABASE_PATH):
    """Return protocol distribution from live captures."""
    with _connection(database_path) as connection:
        rows = connection.execute(
            """
            SELECT protocol, COUNT(*) AS cnt,
                   SUM(CASE WHEN predicted_label='Attack' THEN 1 ELSE 0 END) AS attacks
            FROM live_captures
            GROUP BY protocol
            ORDER BY cnt DESC
            """
        ).fetchall()
    return [dict(row) for row in rows]


# ---------------------------------------------------------------------------
# MITRE ATT&CK T1046 — mitre_t1046_events table helpers
# ---------------------------------------------------------------------------

def save_t1046_event(event_dict, *, database_path=DATABASE_PATH):
    """
    Persist one T1046 detection event and return its id.

    expected keys: detection_type, severity, src_ip, dst_ips (JSON str),
                   dst_ports (JSON str), protocol, connection_count,
                   time_window_sec, first_seen, last_seen,
                   evidence_summary, alert_id (optional)
    """
    with _connection(database_path) as connection:
        cursor = connection.execute(
            """
            INSERT INTO mitre_t1046_events
                (detection_type, technique_id, tactic_id, severity, src_ip,
                 dst_ips, dst_ports, protocol, connection_count, time_window_sec,
                 first_seen, last_seen, evidence_summary, alert_id)
            VALUES (?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?)
            """,
            (
                event_dict.get("detection_type", ""),
                event_dict.get("technique_id", "T1046"),
                event_dict.get("tactic_id", "TA0007"),
                event_dict.get("severity", "warning"),
                event_dict.get("src_ip", ""),
                event_dict.get("dst_ips"),
                event_dict.get("dst_ports"),
                event_dict.get("protocol"),
                event_dict.get("connection_count", 0),
                event_dict.get("time_window_sec", event_dict.get("time_window_seconds", 60)),
                event_dict.get("first_seen"),
                event_dict.get("last_seen"),
                event_dict.get("evidence_summary"),
                event_dict.get("alert_id"),
            ),
        )
        return cursor.lastrowid


def get_recent_t1046_events(limit=50, *, database_path=DATABASE_PATH):
    """Return recent T1046 detection events, newest first."""
    _require_limit(limit)
    with _connection(database_path) as connection:
        rows = connection.execute(
            """
            SELECT id, timestamp, detection_type, technique_id, tactic_id,
                   severity, src_ip, dst_ips, dst_ports, protocol,
                   connection_count, time_window_sec, first_seen, last_seen,
                   evidence_summary, alert_id
            FROM mitre_t1046_events
            ORDER BY timestamp DESC, id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_t1046_summary(*, database_path=DATABASE_PATH):
    """
    Return aggregate statistics for the MITRE ATT&CK dashboard card.
    Counts by detection_type and severity; unique source IPs; total events.
    """
    with _connection(database_path) as connection:
        total = connection.execute(
            "SELECT COUNT(*) AS cnt FROM mitre_t1046_events"
        ).fetchone()["cnt"]

        type_rows = connection.execute(
            """
            SELECT detection_type, COUNT(*) AS cnt
            FROM mitre_t1046_events
            GROUP BY detection_type
            ORDER BY cnt DESC
            """
        ).fetchall()

        sev_rows = connection.execute(
            """
            SELECT severity, COUNT(*) AS cnt
            FROM mitre_t1046_events
            GROUP BY severity
            ORDER BY cnt DESC
            """
        ).fetchall()

        unique_ips = connection.execute(
            "SELECT COUNT(DISTINCT src_ip) AS cnt FROM mitre_t1046_events"
        ).fetchone()["cnt"]

        open_alerts = connection.execute(
            """
            SELECT COUNT(*) AS cnt FROM alerts
            WHERE source = 'mitre_t1046' AND status = 'open'
            """
        ).fetchone()["cnt"]

    return {
        "total_events":  total,
        "unique_src_ips": unique_ips,
        "open_alerts":   open_alerts,
        "by_type": {r["detection_type"]: r["cnt"] for r in type_rows},
        "by_severity": {r["severity"]: r["cnt"] for r in sev_rows},
    }


def get_t1046_stats(*, database_path=DATABASE_PATH):
    """Alias kept for compatibility with mitre_t1046.py import."""
    return get_t1046_summary(database_path=database_path)


def get_t1046_events_for_ip(src_ip, *, limit=20, database_path=DATABASE_PATH):
    """Return all T1046 events for a specific source IP, newest first."""
    _require_text(src_ip, "src_ip")
    _require_limit(limit)
    with _connection(database_path) as connection:
        rows = connection.execute(
            """
            SELECT id, timestamp, detection_type, severity, src_ip,
                   dst_ips, dst_ports, protocol, connection_count,
                   time_window_sec, first_seen, last_seen, evidence_summary, alert_id
            FROM mitre_t1046_events
            WHERE src_ip = ?
            ORDER BY timestamp DESC, id DESC
            LIMIT ?
            """,
            (src_ip, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def check_t1046_duplicate(src_ip, detection_type, *, within_minutes=5, database_path=DATABASE_PATH):
    """
    Return True if an event with the same src_ip + detection_type already
    exists within the last within_minutes minutes (duplicate suppression).
    """
    if not src_ip or not detection_type:
        return False
    with _connection(database_path) as connection:
        row = connection.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM mitre_t1046_events
            WHERE src_ip = ?
              AND detection_type = ?
              AND timestamp >= DATETIME('now', ? || ' minutes')
            """,
            (src_ip, detection_type, f"-{within_minutes}"),
        ).fetchone()
    return row["cnt"] > 0


def get_t1046_recent_sources(*, limit=10, database_path=DATABASE_PATH):
    """Return the most recently active source IPs with their detection counts."""
    _require_limit(limit)
    with _connection(database_path) as connection:
        rows = connection.execute(
            """
            SELECT src_ip,
                   COUNT(*) AS total_events,
                   MAX(timestamp) AS last_seen,
                   GROUP_CONCAT(DISTINCT detection_type) AS types
            FROM mitre_t1046_events
            GROUP BY src_ip
            ORDER BY last_seen DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]
