"""Security report generation helpers."""

from datetime import datetime
from pathlib import Path

from modules.database import (
    DATABASE_PATH,
    get_alert_counts,
    get_analysis_history,
    get_analysis_metrics,
    get_analysis_session,
    get_attack_category_breakdown,
    get_dashboard_summary,
    get_live_traffic_summary,
    get_recent_alerts,
    get_recent_t1046_events,
    get_t1046_summary,
)


def generate_summary_report(*, database_path=DATABASE_PATH) -> dict:
    """Build a full security summary report as a plain dict."""
    summary = get_dashboard_summary(database_path=database_path)
    alert_counts = get_alert_counts(database_path=database_path)
    recent_alerts = get_recent_alerts(limit=10, database_path=database_path)
    live_summary = get_live_traffic_summary(minutes=60, database_path=database_path)
    history = get_analysis_history(limit=10, database_path=database_path)

    # MITRE ATT&CK T1046 section
    t1046_summary = {}
    t1046_recent  = []
    try:
        t1046_summary = get_t1046_summary(database_path=database_path)
        t1046_recent  = get_recent_t1046_events(limit=5, database_path=database_path)
    except Exception:
        pass

    return {
        "report_type": "summary",
        "generated_at": datetime.utcnow().isoformat(),
        "analysis_sessions": summary.get("analysis_sessions", 0),
        "total_detections": summary.get("total_detections", 0),
        "total_attacks": summary.get("total_attacks", 0),
        "total_normal": summary.get("total_normal", 0),
        "open_alerts": summary.get("open_alerts", 0),
        "live_flows": summary.get("live_flows", 0),
        "live_attacks": summary.get("live_attacks", 0),
        "category_breakdown": summary.get("category_breakdown", []),
        "alert_counts": alert_counts,
        "recent_alerts": [
            {
                "id": a["id"],
                "timestamp": a["timestamp"],
                "severity": a["severity"],
                "title": a["title"],
                "attack_category": a["attack_category"],
                "status": a["status"],
            }
            for a in recent_alerts
        ],
        "live_summary": live_summary,
        "recent_analyses": [
            {
                "id": a["id"],
                "timestamp": a["timestamp"],
                "filename": a["filename"],
                "total_records": a["total_records"],
                "attack_count": a["attack_count"],
                "normal_count": a["normal_count"],
            }
            for a in history
        ],
        "mitre_t1046": {
            "technique_id":    "T1046",
            "technique_name":  "Network Service Discovery",
            "tactic_id":       "TA0007",
            "tactic_name":     "Discovery",
            "total_events":    t1046_summary.get("total_events", 0),
            "unique_src_ips":  t1046_summary.get("unique_src_ips", 0),
            "open_alerts":     t1046_summary.get("open_alerts", 0),
            "by_type":         t1046_summary.get("by_type", {}),
            "by_severity":     t1046_summary.get("by_severity", {}),
            "recent_events": [
                {
                    "id":             e["id"],
                    "timestamp":      e["timestamp"],
                    "detection_type": e["detection_type"],
                    "severity":       e["severity"],
                    "src_ip":         e["src_ip"],
                    "connection_count": e["connection_count"],
                    "evidence_summary": e["evidence_summary"],
                }
                for e in t1046_recent
            ],
        },
    }


def generate_analysis_report(session_id: int, *, database_path=DATABASE_PATH) -> dict:
    """Build a detailed report for one CSV analysis session."""
    session = get_analysis_session(session_id, database_path=database_path)
    if session is None:
        raise ValueError(f"Analysis session {session_id} does not exist.")

    metrics = get_analysis_metrics(session_id, database_path=database_path)
    categories = get_attack_category_breakdown(session_id, database_path=database_path)

    attack_rate = (
        session["attack_count"] / session["total_records"]
        if session["total_records"] > 0 else 0.0
    )

    # MITRE ATT&CK T1046 section
    t1046_summary = {}
    t1046_recent  = []
    try:
        t1046_summary = get_t1046_summary(database_path=database_path)
        t1046_recent  = get_recent_t1046_events(limit=5, database_path=database_path)
    except Exception:
        pass

    return {
        "report_type": "analysis",
        "generated_at": datetime.utcnow().isoformat(),
        "session_id": session_id,
        "session": session,
        "attack_rate": round(attack_rate, 4),
        "metrics": {
            "labeled_count": metrics["labeled_count"],
            "unlabeled_count": metrics["unlabeled_count"],
            "accuracy": metrics["accuracy"],
            "precision": metrics["precision"],
            "recall": metrics["recall"],
            "f1_score": metrics["f1_score"],
            "confusion": metrics["confusion"],
        },
        "categories": categories,
        "mitre_t1046": {
            "technique_id":   "T1046",
            "technique_name": "Network Service Discovery",
            "tactic_id":      "TA0007",
            "tactic_name":    "Discovery",
            "total_events":   t1046_summary.get("total_events", 0),
            "unique_src_ips": t1046_summary.get("unique_src_ips", 0),
            "open_alerts":    t1046_summary.get("open_alerts", 0),
            "by_type":        t1046_summary.get("by_type", {}),
            "by_severity":    t1046_summary.get("by_severity", {}),
            "recent_events": [
                {
                    "id":               e["id"],
                    "timestamp":        e["timestamp"],
                    "detection_type":   e["detection_type"],
                    "severity":         e["severity"],
                    "src_ip":           e["src_ip"],
                    "connection_count": e["connection_count"],
                    "evidence_summary": e["evidence_summary"],
                }
                for e in t1046_recent
            ],
        },
    }
