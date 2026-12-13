"""
Hybrid AI Threat Detection — combines Random Forest + Isolation Forest.

The two models complement each other:

  Random Forest (ExtraTreesClassifier)
      Trained on labelled CIC-IDS2017 data.
      Detects KNOWN attack patterns with a calibrated probability threshold.
      Output: 'Attack' or 'Normal' + attack probability score.

  Isolation Forest
      Trained on BENIGN-only traffic (normal-only).
      Detects UNKNOWN / novel patterns that deviate from normal behaviour.
      Output: 'Anomaly' or 'Normal' + anomaly score.

Fusion logic
------------
  RF=Attack                       → combined_label='Attack'    (confirmed known threat)
  RF=Normal  +  IF=Anomaly        → combined_label='Suspicious' (novel/unknown behaviour)
  RF=Normal  +  IF=Normal         → combined_label='Normal'
  IF not loaded                   → combined_label = RF result only

Both models are optional. The detector degrades gracefully if the
Isolation Forest has not been trained yet (run train_isolation_forest.py).
"""

from __future__ import annotations

import pickle
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import numpy as np
import pandas as pd

try:
    import joblib
    _JOBLIB_AVAILABLE = True
except ImportError:
    _JOBLIB_AVAILABLE = False

PROJECT_FOLDER  = Path(__file__).resolve().parent.parent
RF_MODEL_PATH   = PROJECT_FOLDER / "models" / "intrusion_detection_model.joblib"
IF_MODEL_PATH   = PROJECT_FOLDER / "models" / "isolation_forest_model.joblib"


# ---------------------------------------------------------------------------
# Result dataclass
# ---------------------------------------------------------------------------

@dataclass
class HybridResult:
    # Random Forest outputs
    rf_label:       str   = "Normal"    # 'Attack' | 'Normal'
    rf_confidence:  float = 0.0         # confidence in the RF prediction
    rf_attack_score: float = 0.0        # raw attack probability from RF

    # Isolation Forest outputs (None if IF not loaded)
    if_label:       Optional[str]   = None   # 'Anomaly' | 'Normal' | None
    if_anomaly_score: Optional[float] = None  # negative: more anomalous
    if_is_anomaly:  Optional[bool]  = None   # True if score <= threshold

    # Combined / fused outputs
    combined_label:    str = "Normal"    # 'Attack' | 'Suspicious' | 'Normal'
    combined_severity: str = "low"       # 'critical' | 'high' | 'medium' | 'low'
    detection_source:  str = "rf"        # 'rf' | 'if' | 'rf+if'

    # Metadata
    rf_loaded: bool = False
    if_loaded: bool = False


# ---------------------------------------------------------------------------
# Hybrid detector
# ---------------------------------------------------------------------------

class HybridDetector:
    """
    Load both models once and reuse for repeated predictions.
    Thread-safe for read (predict) operations — both models are immutable
    after loading.
    """

    def __init__(self):
        self._rf_model        = None
        self._rf_feature_names: list[str] = []
        self._rf_threshold:   float = 0.5
        self._rf_attack_idx:  int   = 1

        self._if_model        = None
        self._if_feature_names: list[str] = []
        self._if_score_threshold: float = -0.5
        self._if_imputer_medians: Optional[np.ndarray] = None

        self._rf_loaded = False
        self._if_loaded = False
        self._rf_error: Optional[str] = None
        self._if_error: Optional[str] = None

        self._load_models()

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def _load_models(self):
        """Load both models. Errors are recorded but do not raise."""
        if not _JOBLIB_AVAILABLE:
            self._rf_error = "joblib is not installed."
            self._if_error = "joblib is not installed."
            return

        # --- Random Forest ---
        try:
            if RF_MODEL_PATH.is_file():
                bundle = joblib.load(RF_MODEL_PATH)
                self._rf_model         = bundle["model"]
                self._rf_feature_names = bundle["feature_names"]
                self._rf_threshold     = float(bundle.get("attack_threshold", 0.5))
                classes = [str(c) for c in self._rf_model.classes_]
                self._rf_attack_idx = classes.index("Attack") if "Attack" in classes else 1
                self._rf_loaded = True
            else:
                self._rf_error = f"RF model not found at {RF_MODEL_PATH}"
        except Exception as exc:
            self._rf_error = f"RF load failed: {exc}"

        # --- Isolation Forest ---
        try:
            if IF_MODEL_PATH.is_file():
                bundle = joblib.load(IF_MODEL_PATH)
                self._if_model            = bundle["isolation_forest"]
                self._if_feature_names    = bundle["feature_names"]
                self._if_score_threshold  = float(bundle.get("score_threshold", -0.5))
                self._if_imputer_medians  = bundle.get("rf_imputer_medians")
                self._if_loaded = True
            else:
                self._if_error = (
                    f"IF model not found at {IF_MODEL_PATH}. "
                    "Run python train_isolation_forest.py to train it."
                )
        except Exception as exc:
            self._if_error = f"IF load failed: {exc}"

    # ------------------------------------------------------------------
    # Preprocessing
    # ------------------------------------------------------------------

    def _prepare_rf_input(self, feature_dict: dict) -> Optional[pd.DataFrame]:
        """Build a single-row DataFrame in the exact order the RF expects."""
        if not self._rf_feature_names:
            return None
        row = {name: feature_dict.get(name, np.nan) for name in self._rf_feature_names}
        df = pd.DataFrame([row])
        df = df.replace([np.inf, -np.inf], np.nan)
        return df

    def _prepare_if_input(self, feature_dict: dict) -> Optional[np.ndarray]:
        """
        Build a 1×77 numpy array for the IF, applying the same median
        imputation used during IF training (copied from the RF imputer).
        """
        if not self._if_feature_names:
            return None
        row = np.array(
            [feature_dict.get(name, np.nan) for name in self._if_feature_names],
            dtype=np.float32,
        )
        # Apply median imputation manually using stored RF medians
        if self._if_imputer_medians is not None:
            nan_mask = ~np.isfinite(row)
            row[nan_mask] = self._if_imputer_medians[nan_mask]
        else:
            # Fallback: replace any NaN/Inf with 0
            row = np.where(np.isfinite(row), row, 0.0)
        return row.reshape(1, -1)

    # ------------------------------------------------------------------
    # Prediction
    # ------------------------------------------------------------------

    def predict(self, feature_dict: dict) -> HybridResult:
        """
        Score one flow's 77-feature dict through both models and return
        a HybridResult with individual and combined labels.

        Parameters
        ----------
        feature_dict : dict mapping feature name → numeric value.
                       Missing values are handled via median imputation.
        """
        result = HybridResult(rf_loaded=self._rf_loaded, if_loaded=self._if_loaded)

        # ── Random Forest ────────────────────────────────────────────────
        if self._rf_loaded and self._rf_model is not None:
            try:
                df = self._prepare_rf_input(feature_dict)
                proba = self._rf_model.predict_proba(df)
                attack_score = float(proba[0][self._rf_attack_idx])
                rf_label = "Attack" if attack_score >= self._rf_threshold else "Normal"
                rf_confidence = attack_score if rf_label == "Attack" else 1.0 - attack_score

                result.rf_label        = rf_label
                result.rf_attack_score = round(attack_score, 4)
                result.rf_confidence   = round(rf_confidence, 4)
            except Exception as exc:
                result.rf_label = "Normal"

        # ── Isolation Forest ─────────────────────────────────────────────
        if self._if_loaded and self._if_model is not None:
            try:
                X = self._prepare_if_input(feature_dict)
                score = float(self._if_model.score_samples(X)[0])
                is_anomaly = score <= self._if_score_threshold

                result.if_anomaly_score = round(score, 4)
                result.if_is_anomaly    = is_anomaly
                result.if_label         = "Anomaly" if is_anomaly else "Normal"
            except Exception:
                pass

        # ── Fusion ───────────────────────────────────────────────────────
        rf_attack  = result.rf_label == "Attack"
        if_anomaly = result.if_is_anomaly is True

        if rf_attack:
            result.combined_label   = "Attack"
            result.detection_source = "rf+if" if if_anomaly else "rf"
        elif if_anomaly:
            result.combined_label   = "Suspicious"
            result.detection_source = "if"
        else:
            result.combined_label   = "Normal"
            result.detection_source = "rf+if" if self._if_loaded else "rf"

        # ── Severity ──────────────────────────────────────────────────────
        result.combined_severity = self._compute_severity(result)

        return result

    def _compute_severity(self, result: HybridResult) -> str:
        """Derive a 4-level severity from RF confidence and IF anomaly score."""
        if result.combined_label == "Normal":
            return "low"

        if result.combined_label == "Suspicious":
            # Novel anomaly — severity based on how anomalous it is
            if result.if_anomaly_score is not None:
                score = abs(result.if_anomaly_score)
                if score > 0.3:
                    return "high"
                return "medium"
            return "medium"

        # Attack
        conf = result.rf_attack_score
        if conf >= 0.85:
            return "critical"
        if conf >= 0.60:
            return "high"
        if conf >= 0.30:
            return "medium"
        return "low"

    # ------------------------------------------------------------------
    # Status
    # ------------------------------------------------------------------

    def status(self) -> dict:
        """Return which models are loaded — used by /api/health."""
        return {
            "rf_loaded":  self._rf_loaded,
            "rf_error":   self._rf_error,
            "if_loaded":  self._if_loaded,
            "if_error":   self._if_error,
            "rf_path":    str(RF_MODEL_PATH),
            "if_path":    str(IF_MODEL_PATH),
        }


# ---------------------------------------------------------------------------
# Module-level singleton — loaded once at import time
# ---------------------------------------------------------------------------

_detector: Optional[HybridDetector] = None


def get_detector() -> HybridDetector:
    """Return the shared HybridDetector instance, creating it on first call."""
    global _detector
    if _detector is None:
        _detector = HybridDetector()
    return _detector


def predict_flow(feature_dict: dict) -> HybridResult:
    """Convenience function: score one feature dict via the shared detector."""
    return get_detector().predict(feature_dict)
