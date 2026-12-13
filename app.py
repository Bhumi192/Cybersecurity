"""Flask dashboard for the AI-based network intrusion detection system."""

import csv
import io
import json
import pickle
import sqlite3
import zlib
from datetime import datetime
from pathlib import Path

import joblib
import pandas as pd
from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    stream_with_context,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

from modules.database import (
    DATABASE_PATH,
    create_alert,
    get_alert,
    get_alert_counts,
    get_analysis_history,
    get_analysis_metrics,
    get_analysis_session,
    get_attack_category_breakdown,
    get_dashboard_summary,
    get_detection_history,
    get_live_traffic_summary,
    get_recent_alerts,
    get_recent_detections,
    get_recent_live_flows,
    get_report,
    get_report_history,
    get_traffic_protocol_breakdown,
    get_traffic_stats_history,
    initialize_database,
    iter_analysis_detections,
    save_analysis,
    save_live_flow,
    save_report,
    update_alert_notes,
    update_alert_status,
)
from modules.network_monitor import (
    SCAPY_AVAILABLE,
    NetworkMonitor,
    get_default_interface,
    list_interfaces,
)
from modules.reports import generate_summary_report, generate_analysis_report
from modules.explainer import explain_flow
from modules.hybrid_detection import get_detector as _get_hybrid_detector
from modules.mitre_t1046 import run_detection as _run_t1046, TECHNIQUE_INFO
from modules.database import (
    get_recent_t1046_events,
    get_t1046_summary,
    get_t1046_recent_sources,
)
from train_model import LABEL_COLUMN, clean_frame_columns, numeric_features, map_attack_category


PROJECT_FOLDER = Path(__file__).resolve().parent
MODEL_PATH = PROJECT_FOLDER / "models" / "intrusion_detection_model.joblib"
EVAL_RESULTS_PATH = PROJECT_FOLDER / "models" / "evaluation_results.json"
CHUNK_SIZE = 5_000
MAX_UPLOAD_SIZE = 256 * 1024 * 1024

app = Flask(__name__)
app.config["DATABASE_PATH"] = DATABASE_PATH
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_SIZE
app.secret_key = "nids-dev-secret-change-in-production"


# ---------------------------------------------------------------------------
# Model loading
# ---------------------------------------------------------------------------

class ModelLoadError(Exception):
    pass


def load_saved_model():
    if not MODEL_PATH.is_file():
        raise ModelLoadError("Model file is missing: models/intrusion_detection_model.joblib")
    try:
        bundle = joblib.load(MODEL_PATH)
    except (OSError, EOFError, ValueError, TypeError, ImportError,
            AttributeError, KeyError, IndexError, pickle.UnpicklingError, zlib.error) as e:
        raise ModelLoadError(f"Could not load model: {type(e).__name__}: {e}") from e

    if not isinstance(bundle, dict):
        raise ModelLoadError("The saved model file does not contain the expected bundle.")
    model = bundle.get("model")
    feature_names = bundle.get("feature_names")
    if not callable(getattr(model, "predict", None)):
        raise ModelLoadError("Bundle does not contain a usable prediction model.")
    if not callable(getattr(model, "predict_proba", None)):
        raise ModelLoadError("Bundle does not provide attack probabilities.")
    if not isinstance(feature_names, list) or not feature_names:
        raise ModelLoadError("Bundle does not contain required feature names.")
    if not all(isinstance(n, str) and n for n in feature_names):
        raise ModelLoadError("Bundle contains invalid feature names.")
    attack_threshold = bundle.get("attack_threshold", 0.5)
    if (isinstance(attack_threshold, bool)
            or not isinstance(attack_threshold, (int, float))
            or not 0.0 <= attack_threshold <= 1.0):
        raise ModelLoadError("Bundle contains an invalid attack threshold.")
    model_name = bundle.get("model_name") or ""
    if not model_name:
        classifier = getattr(model, "named_steps", {}).get("classifier", model)
        model_name = type(classifier).__name__
    supported_categories = bundle.get("supported_attack_categories", [])
    top_importances = bundle.get("top_feature_importances", [])
    return model, feature_names, float(attack_threshold), model_name, supported_categories, top_importances


MODEL = None
MODEL_FEATURE_NAMES = []
ATTACK_THRESHOLD = 0.5
MODEL_NAME = "Unavailable"
MODEL_LOAD_ERROR = None
SUPPORTED_CATEGORIES = []
TOP_IMPORTANCES = []

try:
    MODEL, MODEL_FEATURE_NAMES, ATTACK_THRESHOLD, MODEL_NAME, SUPPORTED_CATEGORIES, TOP_IMPORTANCES = load_saved_model()
    app.logger.info("Model loaded: %s", MODEL_NAME)
except ModelLoadError as e:
    MODEL_LOAD_ERROR = str(e)
    app.logger.error("Model load failed: %s", MODEL_LOAD_ERROR)

DATABASE_READY = False
DATABASE_ERROR = None
try:
    initialize_database()
    DATABASE_READY = True
except (OSError, sqlite3.Error) as e:
    DATABASE_ERROR = str(e)
    app.logger.exception("Database init failed.")

# ---------------------------------------------------------------------------
# Global live monitor (one instance per process)
# ---------------------------------------------------------------------------
_MONITOR: NetworkMonitor | None = None


def _get_monitor() -> NetworkMonitor | None:
    return _MONITOR


def _flow_callback(flow_dict: dict):
    """Called by the monitor thread for every classified live flow."""
    db_path = app.config["DATABASE_PATH"]
    try:
        interface = flow_dict.get("interface") or (
            _MONITOR._current_interface if _MONITOR else None
        )
        save_live_flow(flow_dict, interface=interface, database_path=db_path)

        # ── Hybrid detection: enrich RF label with Isolation Forest ──────
        # The feature_dict is not stored in the flow record after classification,
        # but hybrid_detection can re-score using the stored flow metadata as a
        # lightweight proxy.  Full 77-feature scoring happens inside the monitor
        # thread; here we use whatever the monitor already decided (predicted_label
        # and attack_score) and add the IF anomaly judgement.
        hybrid_label    = flow_dict.get("predicted_label", "Normal")
        hybrid_severity = "high"
        hybrid_source   = "live"

        try:
            detector = _get_hybrid_detector()
            if detector.status()["if_loaded"]:
                # Build a minimal proxy feature dict from stored metadata so
                # the IF imputer can still produce a valid score.
                proxy = {
                    "destination_port":        flow_dict.get("dst_port", 0) or 0,
                    "flow_duration":           flow_dict.get("duration_us", 0) or 0,
                    "total_fwd_packets":       flow_dict.get("packet_count", 0) or 0,
                    "total_backward_packets":  0,
                    "flow_bytes_s":            0,
                    "flow_packets_s": (
                        (flow_dict.get("packet_count") or 0) /
                        max((flow_dict.get("duration_us") or 1) / 1_000_000, 1e-9)
                    ),
                }
                result = detector.predict(proxy)
                hybrid_label    = result.combined_label   # 'Attack'/'Suspicious'/'Normal'
                hybrid_severity = result.combined_severity
                hybrid_source   = "live+" + result.detection_source
        except Exception:
            pass  # fall back to plain RF label

        if hybrid_label in ("Attack", "Suspicious"):
            severity_map = {"critical": "critical", "high": "high",
                            "medium": "warning", "low": "warning"}
            alert_sev   = severity_map.get(hybrid_severity, "high")
            alert_title = (
                "Live Attack Detected" if hybrid_label == "Attack"
                else "Suspicious Traffic Detected"
            )
            message = (
                f"{alert_title}: {flow_dict.get('src_ip')} "
                f"→ {flow_dict.get('dst_ip')}:{flow_dict.get('dst_port')} "
                f"({flow_dict.get('protocol')}) "
                f"confidence {flow_dict.get('confidence', 0):.1%} "
                f"[source: {hybrid_source}]"
            )
            create_alert(
                severity       = alert_sev,
                title          = alert_title,
                message        = message,
                attack_category= None,
                source         = "live",
                src_ip         = flow_dict.get("src_ip"),
                dst_ip         = flow_dict.get("dst_ip"),
                database_path  = db_path,
            )
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _db_path():
    return app.config["DATABASE_PATH"]


def get_top_feature_importances(limit=10):
    if TOP_IMPORTANCES:
        items = TOP_IMPORTANCES[:limit]
        largest = items[0]["importance"] if items else 1.0
        return [
            {
                "name": item["feature"],
                "importance": item["importance"],
                "bar_width": item["importance"] / largest * 100 if largest else 0,
            }
            for item in items
        ]
    if MODEL is None:
        return []
    classifier = getattr(MODEL, "named_steps", {}).get("classifier")
    importances = getattr(classifier, "feature_importances_", None)
    if importances is None or len(importances) != len(MODEL_FEATURE_NAMES):
        return []
    ranked = sorted(
        zip(MODEL_FEATURE_NAMES, importances), key=lambda x: float(x[1]), reverse=True
    )[:limit]
    largest = float(ranked[0][1]) if ranked else 0.0
    return [
        {"name": n, "importance": float(v), "bar_width": float(v) / largest * 100 if largest else 0}
        for n, v in ranked
    ]


def _load_eval_results():
    if EVAL_RESULTS_PATH.is_file():
        try:
            with EVAL_RESULTS_PATH.open("r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return None


# ---------------------------------------------------------------------------
# Routes: Dashboard (home)
# ---------------------------------------------------------------------------

@app.route("/")
def home():
    db = _db_path()
    summary = {}
    history = []
    recent_alerts = []
    recent_detections = []
    try:
        summary = get_dashboard_summary(database_path=db)
        history = get_analysis_history(limit=8, database_path=db)
        recent_alerts = get_recent_alerts(limit=5, database_path=db)
        recent_detections = get_recent_detections(limit=10, database_path=db)
    except Exception:
        pass

    analysis_id = request.args.get("analysis_id", type=int)
    analysis_result = None
    if analysis_id:
        try:
            analysis_result = get_analysis_session(analysis_id, database_path=db)
        except Exception:
            pass

    monitor = _get_monitor()
    monitor_stats = monitor.stats() if monitor and monitor.is_running else None

    return render_template(
        "index.html",
        page="dashboard",
        model_loaded=MODEL is not None,
        model_name=MODEL_NAME,
        model_error=MODEL_LOAD_ERROR,
        attack_threshold=ATTACK_THRESHOLD,
        supported_categories=SUPPORTED_CATEGORIES,
        top_features=get_top_feature_importances(),
        summary=summary,
        analysis_history=history,
        recent_alerts=recent_alerts,
        recent_detections=recent_detections,
        analysis_result=analysis_result,
        max_upload_mb=MAX_UPLOAD_SIZE // (1024 * 1024),
        monitor_running=monitor.is_running if monitor else False,
        monitor_stats=monitor_stats,
        scapy_available=SCAPY_AVAILABLE,
    )


# ---------------------------------------------------------------------------
# Routes: AI Detection (CSV upload)
# ---------------------------------------------------------------------------

@app.route("/analyze", methods=["POST"])
def analyze_traffic():
    if MODEL is None:
        return render_template("error.html", message="Detection model unavailable.", page="ai_detection"), 503

    uploaded_file = request.files.get("traffic_file")
    if not uploaded_file or not uploaded_file.filename:
        return redirect(url_for("ai_detection", error="No file selected."))

    filename = secure_filename(uploaded_file.filename)
    if not filename or Path(filename).suffix.lower() != ".csv":
        return redirect(url_for("ai_detection", error="Upload a .csv file."))

    db = _db_path()
    try:
        initialize_database(db)
    except (OSError, sqlite3.Error) as e:
        return render_template("error.html", message=f"Database unavailable: {e}", page="ai_detection"), 500

    try:
        header = clean_frame_columns(pd.read_csv(uploaded_file.stream, nrows=0))
        missing = [n for n in MODEL_FEATURE_NAMES if n not in header.columns]
        if missing:
            preview = ", ".join(missing[:8]) + (f" and {len(missing)-8} more" if len(missing) > 8 else "")
            return redirect(url_for("ai_detection", error=f"CSV missing required features: {preview}"))

        expected_columns = header.columns.tolist()
        uploaded_file.stream.seek(0)

        def prediction_chunks():
            rows_read = 0
            usable = {n: 0 for n in MODEL_FEATURE_NAMES}
            classes = [str(c) for c in MODEL.classes_]
            if "Attack" not in classes:
                raise ValueError("Model has no Attack class.")
            attack_idx = classes.index("Attack")

            for chunk in pd.read_csv(uploaded_file.stream, chunksize=CHUNK_SIZE, low_memory=True):
                chunk = clean_frame_columns(chunk)
                if chunk.columns.tolist() != expected_columns:
                    raise ValueError("CSV column layout changed mid-read.")

                labels = (
                    chunk[LABEL_COLUMN].astype("string").str.strip()
                    if LABEL_COLUMN in chunk.columns
                    else pd.Series([None] * len(chunk), index=chunk.index)
                )
                source_features = (
                    chunk.drop(columns=[LABEL_COLUMN]) if LABEL_COLUMN in chunk.columns else chunk
                )
                features = numeric_features(source_features).reindex(columns=MODEL_FEATURE_NAMES)
                for n in MODEL_FEATURE_NAMES:
                    usable[n] += int(features[n].notna().sum())

                probabilities = MODEL.predict_proba(features)
                results = []
                for i in range(len(chunk)):
                    raw_label = labels.iloc[i]
                    actual_label = None
                    attack_category = None
                    if pd.notna(raw_label) and str(raw_label).strip().lower() not in {
                        "", "nan", "none", "null", "na", LABEL_COLUMN
                    }:
                        raw_str = str(raw_label).strip()
                        actual_label = "Normal" if raw_str.upper() in {"BENIGN", "NORMAL"} else "Attack"
                        if actual_label == "Attack":
                            attack_category = map_attack_category(raw_str) or raw_str[:200]

                    attack_score = float(probabilities[i][attack_idx])
                    predicted = "Attack" if attack_score >= ATTACK_THRESHOLD else "Normal"
                    confidence = attack_score if predicted == "Attack" else 1.0 - attack_score
                    results.append((predicted, actual_label, attack_category, confidence))

                rows_read += len(chunk)
                yield results

            if rows_read == 0:
                raise ValueError("CSV has no traffic rows.")
            unusable = [n for n, c in usable.items() if c == 0]
            if unusable:
                raise ValueError("No numeric values for features: " + ", ".join(unusable[:8]))

        try:
            analysis_id = save_analysis(filename, prediction_chunks(), database_path=db)
        except sqlite3.Error as e:
            return render_template("error.html", message=f"Database error saving analysis: {e}", page="ai_detection"), 500

    except (OSError, UnicodeDecodeError, pd.errors.EmptyDataError,
            pd.errors.ParserError, ValueError) as e:
        return redirect(url_for("ai_detection", error=f"Could not analyze CSV: {e}"))

    return redirect(url_for("home", analysis_id=analysis_id))


@app.route("/ai-detection")
def ai_detection():
    db = _db_path()
    history = []
    try:
        history = get_analysis_history(limit=15, database_path=db)
    except Exception:
        pass
    error = request.args.get("error")
    return render_template(
        "ai_detection.html",
        page="ai_detection",
        model_loaded=MODEL is not None,
        model_name=MODEL_NAME,
        model_error=MODEL_LOAD_ERROR,
        attack_threshold=ATTACK_THRESHOLD,
        supported_categories=SUPPORTED_CATEGORIES,
        max_upload_mb=MAX_UPLOAD_SIZE // (1024 * 1024),
        analysis_history=history,
        top_features=get_top_feature_importances(),
        error=error,
    )


# ---------------------------------------------------------------------------
# Routes: Analysis report & export
# ---------------------------------------------------------------------------

@app.route("/analysis/<int:analysis_id>")
def analysis_report(analysis_id):
    db = _db_path()
    analysis = get_analysis_session(analysis_id, database_path=db)
    if analysis is None:
        abort(404)
    metrics = get_analysis_metrics(analysis_id, database_path=db)
    categories = get_attack_category_breakdown(analysis_id, database_path=db)
    return render_template(
        "analysis_report.html",
        page="ai_detection",
        analysis=analysis,
        metrics=metrics,
        categories=categories,
    )


@app.route("/analysis/<int:analysis_id>/export.csv")
def export_analysis(analysis_id):
    db = _db_path()
    if get_analysis_session(analysis_id, database_path=db) is None:
        abort(404)

    def csv_rows():
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["detection_id", "timestamp", "predicted_label",
                         "confidence", "actual_label", "attack_category"])
        yield buf.getvalue()
        for det in iter_analysis_detections(analysis_id, database_path=db):
            buf.seek(0); buf.truncate(0)
            row = [det["id"], det["timestamp"], det["predicted_label"],
                   det["confidence"], det["actual_label"], det["attack_category"]]
            writer.writerow([
                "'" + v if isinstance(v, str) and v.lstrip().startswith(("=", "+", "-", "@")) else v
                for v in row
            ])
            yield buf.getvalue()

    return Response(
        stream_with_context(csv_rows()), mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="analysis-{analysis_id}-predictions.csv"'},
    )


# ---------------------------------------------------------------------------
# Routes: Live Monitoring
# ---------------------------------------------------------------------------

@app.route("/live-monitoring")
def live_monitoring():
    db = _db_path()
    flows = []
    summary = {}
    try:
        flows = get_recent_live_flows(limit=50, database_path=db)
        summary = get_live_traffic_summary(minutes=5, database_path=db)
    except Exception:
        pass

    monitor = _get_monitor()
    interfaces = list_interfaces()
    default_iface = get_default_interface()

    return render_template(
        "live_monitoring.html",
        page="live_monitoring",
        model_loaded=MODEL is not None,
        scapy_available=SCAPY_AVAILABLE,
        monitor_running=monitor.is_running if monitor else False,
        monitor_stats=monitor.stats() if monitor and monitor.is_running else None,
        monitor_error=monitor.error if monitor else None,
        interfaces=interfaces,
        default_interface=default_iface,
        recent_flows=flows,
        live_summary=summary,
    )


@app.route("/live-monitoring/start", methods=["POST"])
def start_monitoring():
    global _MONITOR
    if MODEL is None:
        return jsonify({"ok": False, "error": "Model not loaded."}), 503
    if not SCAPY_AVAILABLE:
        return jsonify({"ok": False, "error": "scapy is not installed."}), 400

    interface = request.form.get("interface") or request.json.get("interface") if request.is_json else request.form.get("interface")

    if _MONITOR and _MONITOR.is_running:
        return jsonify({"ok": True, "message": "Monitor already running."})

    _MONITOR = NetworkMonitor(MODEL, MODEL_FEATURE_NAMES, ATTACK_THRESHOLD, on_flow=_flow_callback)
    _MONITOR._current_interface = interface
    ok = _MONITOR.start(interface=interface or None)
    if ok:
        return jsonify({"ok": True, "message": f"Monitoring started on {interface or 'default interface'}."})
    return jsonify({"ok": False, "error": _MONITOR.error or "Failed to start monitor."}), 500


@app.route("/live-monitoring/stop", methods=["POST"])
def stop_monitoring():
    global _MONITOR
    if _MONITOR is None:
        return jsonify({"ok": True, "message": "Monitor was not running."})
    _MONITOR.stop()
    return jsonify({"ok": True, "message": "Monitoring stopped."})


@app.route("/api/live/flows")
def api_live_flows():
    db = _db_path()
    limit = min(request.args.get("limit", 50, type=int), 200)
    try:
        flows = get_recent_live_flows(limit=limit, database_path=db)
        summary = get_live_traffic_summary(minutes=5, database_path=db)
        monitor = _get_monitor()
        return jsonify({
            "flows": flows,
            "summary": summary,
            "monitor_running": monitor.is_running if monitor else False,
            "monitor_stats": monitor.stats() if monitor and monitor.is_running else None,
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/live/explain/<int:flow_id>")
def api_explain_flow(flow_id):
    """Return a full threat explanation for one live-capture flow."""
    db = _db_path()
    try:
        # Fetch the stored flow row
        import sqlite3 as _sqlite3
        conn = _sqlite3.connect(str(db), timeout=10)
        conn.row_factory = _sqlite3.Row
        row = conn.execute(
            """
            SELECT id, timestamp, src_ip, dst_ip, src_port, dst_port,
                   protocol, packet_count, duration_us, predicted_label,
                   confidence, attack_score, interface
            FROM live_captures WHERE id = ?
            """,
            (flow_id,),
        ).fetchone()
        conn.close()

        if row is None:
            return jsonify({"error": "Flow not found."}), 404

        flow_dict = dict(row)

        # Build a minimal feature dict from stored metadata so the
        # explainer can apply its numeric rules even without the full
        # 77-feature vector (which is not persisted).
        features = {
            "destination_port":     flow_dict.get("dst_port") or 0,
            "flow_duration":        flow_dict.get("duration_us") or 0,
            "total_fwd_packets":    flow_dict.get("packet_count") or 0,
            "total_backward_packets": 0,
            "flow_bytes_s":         0,
            "flow_packets_s":       (
                (flow_dict.get("packet_count") or 0) /
                max((flow_dict.get("duration_us") or 1) / 1_000_000, 1e-9)
            ),
            "syn_flag_count":       0,
            "rst_flag_count":       0,
            "fin_flag_count":       0,
            "psh_flag_count":       0,
            "urg_flag_count":       0,
            "packet_length_variance": 0,
            "down_up_ratio":        0,
            "fwd_packet_length_mean": 0,
        }

        explanation = explain_flow(flow_dict, features)
        return jsonify(explanation)

    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# Routes: Threat Alerts
# ---------------------------------------------------------------------------

@app.route("/alerts")
def threat_alerts():
    db = _db_path()
    alerts = []
    counts = {}
    try:
        status_filter = request.args.get("status")
        alerts = get_recent_alerts(limit=100, status_filter=status_filter or None, database_path=db)
        counts = get_alert_counts(database_path=db)
    except Exception:
        pass
    return render_template(
        "threat_alerts.html",
        page="alerts",
        alerts=alerts,
        counts=counts,
        status_filter=request.args.get("status", ""),
    )


@app.route("/alerts/<int:alert_id>/open", methods=["POST"])
def reopen_alert(alert_id):
    """Move alert back to Open."""
    try:
        update_alert_status(alert_id, "open", database_path=_db_path())
    except Exception:
        pass
    return redirect(url_for("threat_alerts"))


@app.route("/alerts/<int:alert_id>/investigate", methods=["POST"])
def investigate_alert(alert_id):
    """Mark alert as Investigating — records the analyst start time."""
    try:
        update_alert_status(alert_id, "investigating", database_path=_db_path())
    except Exception:
        pass
    return redirect(url_for("threat_alerts"))


@app.route("/alerts/<int:alert_id>/resolve", methods=["POST"])
def resolve_alert(alert_id):
    """Mark alert as Resolved — records the resolution time."""
    try:
        update_alert_status(alert_id, "resolved", database_path=_db_path())
    except Exception:
        pass
    return redirect(url_for("threat_alerts"))


@app.route("/alerts/<int:alert_id>/notes", methods=["POST"])
def save_alert_notes(alert_id):
    """Save or update analyst notes on an alert."""
    notes = request.form.get("notes", "").strip()
    try:
        update_alert_notes(alert_id, notes or None, database_path=_db_path())
    except Exception:
        pass
    return redirect(url_for("threat_alerts"))


# Keep old /acknowledge route pointing to investigate for backward compatibility
@app.route("/alerts/<int:alert_id>/acknowledge", methods=["POST"])
def acknowledge_alert(alert_id):
    try:
        update_alert_status(alert_id, "investigating", database_path=_db_path())
    except Exception:
        pass
    return redirect(url_for("threat_alerts"))


# ---------------------------------------------------------------------------
# Routes: Traffic Analysis
# ---------------------------------------------------------------------------

@app.route("/traffic-analysis")
def traffic_analysis():
    db = _db_path()
    protocol_breakdown = []
    stats_history = []
    live_summary = {}
    category_breakdown = []
    try:
        protocol_breakdown = get_traffic_protocol_breakdown(database_path=db)
        stats_history = get_traffic_stats_history(limit=20, database_path=db)
        live_summary = get_live_traffic_summary(minutes=60, database_path=db)
        summary = get_dashboard_summary(database_path=db)
        category_breakdown = summary.get("category_breakdown", [])
    except Exception:
        summary = {}
    return render_template(
        "traffic_analysis.html",
        page="traffic_analysis",
        protocol_breakdown=protocol_breakdown,
        stats_history=stats_history,
        live_summary=live_summary,
        category_breakdown=category_breakdown,
        summary=summary,
    )


# ---------------------------------------------------------------------------
# Routes: Detection History
# ---------------------------------------------------------------------------

@app.route("/detection-history")
def detection_history():
    db = _db_path()
    label_filter = request.args.get("label")
    category_filter = request.args.get("category")
    detections = []
    try:
        detections = get_detection_history(
            limit=100,
            label_filter=label_filter or None,
            category_filter=category_filter or None,
            database_path=db,
        )
    except Exception:
        pass
    return render_template(
        "detection_history.html",
        page="detection_history",
        detections=detections,
        label_filter=label_filter or "",
        category_filter=category_filter or "",
        supported_categories=SUPPORTED_CATEGORIES,
        total=len(detections),
    )


# ---------------------------------------------------------------------------
# Routes: Reports
# ---------------------------------------------------------------------------

@app.route("/reports")
def reports():
    db = _db_path()
    report_list = []
    try:
        report_list = get_report_history(limit=20, database_path=db)
    except Exception:
        pass
    return render_template(
        "reports.html",
        page="reports",
        report_list=report_list,
    )


@app.route("/reports/generate", methods=["POST"])
def generate_report():
    db = _db_path()
    report_type = request.form.get("report_type", "summary")
    try:
        if report_type == "summary":
            content = generate_summary_report(database_path=db)
            title = f"Security Summary Report — {datetime.utcnow().strftime('%Y-%m-%d %H:%M')} UTC"
        elif report_type == "analysis":
            session_id = request.form.get("session_id", type=int)
            if not session_id:
                return redirect(url_for("reports"))
            content = generate_analysis_report(session_id, database_path=db)
            title = f"Analysis Report #{session_id} — {datetime.utcnow().strftime('%Y-%m-%d %H:%M')} UTC"
        else:
            content = generate_summary_report(database_path=db)
            title = f"Report — {datetime.utcnow().strftime('%Y-%m-%d %H:%M')} UTC"

        report_id = save_report(title, report_type, content, generated_by="dashboard", database_path=db)
        return redirect(url_for("view_report", report_id=report_id))
    except Exception as e:
        return redirect(url_for("reports"))


@app.route("/reports/<int:report_id>")
def view_report(report_id):
    db = _db_path()
    report = get_report(report_id, database_path=db)
    if report is None:
        abort(404)
    return render_template("report_view.html", page="reports", report=report)


@app.route("/reports/<int:report_id>/export.json")
def export_report_json(report_id):
    db = _db_path()
    report = get_report(report_id, database_path=db)
    if report is None:
        abort(404)
    return Response(
        json.dumps(report["content"], indent=2, default=str),
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="report-{report_id}.json"'},
    )


# ---------------------------------------------------------------------------
# Routes: Model Evaluation
# ---------------------------------------------------------------------------

@app.route("/model-evaluation")
def model_evaluation():
    eval_results = _load_eval_results()
    return render_template(
        "model_evaluation.html",
        page="model_evaluation",
        model_loaded=MODEL is not None,
        model_name=MODEL_NAME,
        model_error=MODEL_LOAD_ERROR,
        attack_threshold=ATTACK_THRESHOLD,
        supported_categories=SUPPORTED_CATEGORIES,
        top_features=get_top_feature_importances(limit=20),
        eval_results=eval_results,
    )


# ---------------------------------------------------------------------------
# Routes: Health API
# ---------------------------------------------------------------------------

@app.route("/api/health")
def health():
    model_loaded = MODEL is not None
    db_ready = False
    db_error = None
    try:
        conn = sqlite3.connect(str(_db_path()), timeout=10)
        conn.execute("SELECT 1")
        conn.close()
        db_ready = True
    except (OSError, sqlite3.Error) as e:
        db_error = str(e)

    monitor = _get_monitor()
    return jsonify({
        "application": "running",
        "model_loaded": model_loaded,
        "model_name": MODEL_NAME if model_loaded else None,
        "attack_threshold": ATTACK_THRESHOLD if model_loaded else None,
        "model_error": MODEL_LOAD_ERROR,
        "database_ready": db_ready,
        "database_error": db_error,
        "scapy_available": SCAPY_AVAILABLE,
        "monitor_running": monitor.is_running if monitor else False,
        "supported_categories": SUPPORTED_CATEGORIES,
    }), 200 if (model_loaded and db_ready) else 503


@app.route("/api/stats")
def api_stats():
    db = _db_path()
    try:
        summary = get_dashboard_summary(database_path=db)
        alert_counts = get_alert_counts(database_path=db)
        monitor = _get_monitor()
        return jsonify({
            "summary": summary,
            "alert_counts": alert_counts,
            "monitor_running": monitor.is_running if monitor else False,
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# Error handlers
# ---------------------------------------------------------------------------

@app.errorhandler(RequestEntityTooLarge)
def upload_too_large(e):
    limit_mb = MAX_UPLOAD_SIZE // (1024 * 1024)
    return redirect(url_for("ai_detection", error=f"File too large. Limit is {limit_mb} MB."))


@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", message="Page not found.", page=""), 404


@app.errorhandler(500)
def server_error(e):
    return render_template("error.html", message=f"Server error: {e}", page=""), 500


# ---------------------------------------------------------------------------
# Routes: MITRE ATT&CK T1046 — Network Service Discovery
# ---------------------------------------------------------------------------

@app.route("/mitre-attack")
def mitre_attack():
    """MITRE ATT&CK T1046 dashboard — detection stats, recent events, technique info."""
    db = _db_path()
    t1046_summary  = {}
    recent_events  = []
    top_sources    = []
    hybrid_status  = {}
    try:
        t1046_summary = get_t1046_summary(database_path=db)
        recent_events = get_recent_t1046_events(limit=50, database_path=db)
        top_sources   = get_t1046_recent_sources(limit=10, database_path=db)
        hybrid_status = _get_hybrid_detector().status()
    except Exception:
        pass
    return render_template(
        "mitre_attack.html",
        page           = "mitre_attack",
        technique_info = TECHNIQUE_INFO,
        t1046_summary  = t1046_summary,
        recent_events  = recent_events,
        top_sources    = top_sources,
        hybrid_status  = hybrid_status,
    )


@app.route("/mitre-attack/scan", methods=["POST"])
def mitre_t1046_scan():
    """
    Manually trigger a T1046 detection run against recent live_captures data.
    Returns JSON with the number of new findings persisted.
    Does NOT perform active network scanning.
    """
    db = _db_path()
    window = request.form.get("window_seconds", 60, type=int)
    window = max(10, min(window, 3600))   # clamp to 10 s – 1 hour
    try:
        findings = _run_t1046(database_path=db, window_seconds=window)
        return jsonify({
            "ok":           True,
            "new_findings": len(findings),
            "details":      [f.to_dict() for f in findings],
        })
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500


@app.route("/api/mitre/stats")
def api_mitre_stats():
    """JSON endpoint: T1046 aggregate stats for the dashboard card."""
    try:
        return jsonify(get_t1046_summary(database_path=_db_path()))
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True, use_reloader=False)
