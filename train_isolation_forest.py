"""
Train an Isolation Forest anomaly detector for hybrid threat detection.

Design decisions
----------------
* Training data   – Normal (BENIGN) flows only. This teaches the model what
                    typical traffic looks like; anything that deviates becomes
                    anomalous. Using attack traffic in training would corrupt
                    the model's understanding of "normal".

* Features        – Exactly the same 77 numeric flow features used by the
                    existing ExtraTreesClassifier, in the same order.

* Preprocessing   – The SAME fitted SimpleImputer (median strategy) already
                    stored inside the Random Forest pipeline is reused here.
                    This guarantees both models receive identically imputed data.

* Contamination   – Set to 0.05 (5 %).
                    CIC-IDS2017 Monday and Friday Morning files are >97% BENIGN
                    but contain a tiny fraction of edge-case or mislabelled rows.
                    5 % is a conservative, well-documented starting point for
                    network anomaly detection; it can be tuned after deployment.

* n_estimators    – 200 trees. More than the default (100) for better stability
                    on high-dimensional network flow data.

* max_samples     – "auto" (256 samples per tree) — standard default.

* random_state    – 42, matching the RF training for reproducibility.

Saved artefact
--------------
models/isolation_forest_model.joblib  — dict with:
    'isolation_forest' : fitted IsolationForest
    'feature_names'    : list[str] — same 77 names as the RF bundle
    'contamination'    : float
    'training_files'   : list[str]
    'training_rows'    : int
    'score_threshold'  : float — anomaly score cutoff (chosen as the
                                  contamination-quantile of training scores,
                                  so that ~5 % of training rows are flagged)
    'rf_imputer_medians': np.ndarray — the 77 medians copied from the RF imputer
"""

import argparse
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer

# Re-use column-cleaning utilities from the existing training pipeline.
from train_model import (
    CHUNK_SIZE,
    ID_COLUMNS,
    LABEL_COLUMN,
    RANDOM_STATE,
    SAMPLES_PER_CLASS,
    clean_frame_columns,
    numeric_features,
)

PROJECT_FOLDER = Path(__file__).resolve().parent
DATASET_FOLDER = PROJECT_FOLDER / "dataset" / "machinelearningcsv"
MODEL_FOLDER   = PROJECT_FOLDER / "models"
RF_MODEL_PATH  = MODEL_FOLDER / "intrusion_detection_model.joblib"
IF_MODEL_PATH  = MODEL_FOLDER / "isolation_forest_model.joblib"

# Files that are predominantly BENIGN — ideal for normal-only training.
NORMAL_TRAINING_FILES = [
    "Monday-WorkingHours.pcap_ISCX.csv",           # 100 % BENIGN
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",   # ~99 % BENIGN
]

CONTAMINATION  = 0.05   # expected fraction of outliers in training data
N_ESTIMATORS   = 200
MAX_SAMPLES    = "auto"
NORMAL_ROW_CAP = 20_000  # max BENIGN rows to load (keeps memory bounded)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def load_rf_bundle():
    """Load the fitted RF pipeline and extract feature names and imputer."""
    if not RF_MODEL_PATH.is_file():
        raise FileNotFoundError(
            f"Random Forest model not found at {RF_MODEL_PATH}. "
            "Run train_model.py first."
        )
    bundle = joblib.load(RF_MODEL_PATH)
    model       = bundle["model"]
    feature_names = bundle["feature_names"]
    imputer     = model.named_steps["imputer"]
    if not hasattr(imputer, "statistics_"):
        raise ValueError("RF imputer has not been fitted — run train_model.py first.")
    return feature_names, imputer


def collect_normal_rows(csv_path: Path, feature_names: list[str],
                        rf_imputer: SimpleImputer, row_cap: int) -> pd.DataFrame:
    """
    Stream one CSV and return up to row_cap BENIGN rows, imputed with the
    same medians used by the Random Forest pipeline.
    """
    print(f"  Loading normal rows from: {csv_path.name}")
    rng = np.random.default_rng(RANDOM_STATE)
    reservoir = None
    seen       = 0

    for chunk in pd.read_csv(csv_path, chunksize=CHUNK_SIZE, low_memory=True):
        chunk = clean_frame_columns(chunk)
        if LABEL_COLUMN not in chunk.columns:
            print(f"    WARNING: no label column in {csv_path.name}, skipping.")
            break

        labels = chunk[LABEL_COLUMN].astype("string").str.strip()
        benign_mask = labels.str.upper() == "BENIGN"
        benign_rows = chunk.loc[benign_mask]
        if benign_rows.empty:
            continue

        # Extract only the 77 model features (drop label + ID columns)
        feats = numeric_features(benign_rows.drop(columns=[LABEL_COLUMN], errors="ignore"))
        feats = feats.reindex(columns=feature_names)  # enforce exact order

        # Impute with RF medians so preprocessing is identical at inference
        imputed = pd.DataFrame(
            rf_imputer.transform(feats),
            columns=feature_names,
        )

        # Reservoir sampling to stay within row_cap
        new_count = len(imputed)
        total = seen + new_count
        keep  = min(row_cap, total)

        if seen == 0:
            idx = rng.choice(new_count, size=min(keep, new_count), replace=False)
            reservoir = imputed.iloc[idx].copy()
        else:
            old_keep = int(rng.hypergeometric(seen, new_count, keep))
            new_keep = keep - old_keep
            if reservoir is not None and old_keep < len(reservoir):
                reservoir = reservoir.sample(n=old_keep, random_state=int(rng.integers(0, 2**31)))
            if new_keep > 0 and new_keep <= new_count:
                new_sample = imputed.sample(n=new_keep, random_state=int(rng.integers(0, 2**31)))
                reservoir = pd.concat([reservoir, new_sample], ignore_index=True)
        seen = total

    print(f"    Collected {len(reservoir) if reservoir is not None else 0:,} BENIGN rows "
          f"(from {seen:,} total BENIGN seen).")
    return reservoir if reservoir is not None else pd.DataFrame(columns=feature_names)


def choose_score_threshold(isolation_forest: IsolationForest,
                            X_train: np.ndarray,
                            contamination: float) -> float:
    """
    Compute the contamination-quantile of training anomaly scores so that
    exactly (contamination * 100)% of training rows are flagged as anomalous.

    IsolationForest.score_samples() returns a negative anomaly score:
        more negative  →  more anomalous
        closer to 0    →  more normal
    """
    scores = isolation_forest.score_samples(X_train)
    threshold = float(np.quantile(scores, contamination))
    flagged   = int((scores <= threshold).sum())
    print(f"  Score threshold: {threshold:.6f} "
          f"({flagged}/{len(scores)} training rows flagged, "
          f"target {contamination*100:.1f}%)")
    return threshold


# ---------------------------------------------------------------------------
# Main training function
# ---------------------------------------------------------------------------

def train_and_save(dataset_folder: Path, model_folder: Path,
                   contamination: float, normal_row_cap: int):

    # ── Step 1: Load RF bundle to get feature names and fitted imputer ──────
    print("Loading Random Forest bundle to extract features and imputer medians...")
    feature_names, rf_imputer = load_rf_bundle()
    print(f"  Features: {len(feature_names)}")
    print(f"  Imputer medians (first 5): {rf_imputer.statistics_[:5].tolist()}")

    # ── Step 2: Collect normal-only training data ───────────────────────────
    print("\nCollecting BENIGN-only training rows...")
    frames     = []
    used_files = []
    for fname in NORMAL_TRAINING_FILES:
        csv_path = dataset_folder / fname
        if not csv_path.is_file():
            print(f"  SKIPPING (not found): {fname}")
            continue
        df = collect_normal_rows(csv_path, feature_names, rf_imputer, normal_row_cap)
        if not df.empty:
            frames.append(df)
            used_files.append(fname)

    if not frames:
        raise ValueError("No BENIGN rows collected — check dataset path and CSV files.")

    X_train = pd.concat(frames, ignore_index=True).values.astype(np.float32)
    # Replace any remaining NaN/Inf that slipped through (should be none)
    X_train = np.where(np.isfinite(X_train), X_train, 0.0)

    total_rows = X_train.shape[0]
    print(f"\nTotal BENIGN training rows: {total_rows:,}")
    print(f"Feature matrix shape: {X_train.shape}")

    # ── Step 3: Train Isolation Forest ─────────────────────────────────────
    print(f"\nTraining IsolationForest "
          f"(n_estimators={N_ESTIMATORS}, contamination={contamination}, "
          f"max_samples={MAX_SAMPLES}, random_state={RANDOM_STATE})...")
    iso_forest = IsolationForest(
        n_estimators   = N_ESTIMATORS,
        contamination  = contamination,
        max_samples    = MAX_SAMPLES,
        random_state   = RANDOM_STATE,
        n_jobs         = -1,
    )
    iso_forest.fit(X_train)
    print("  Training complete.")

    # ── Step 4: Compute score threshold ────────────────────────────────────
    print("\nComputing anomaly score threshold on training data...")
    score_threshold = choose_score_threshold(iso_forest, X_train, contamination)

    # Sanity check: sklearn internal threshold
    sklearn_threshold = iso_forest.threshold_
    print(f"  sklearn internal threshold_: {sklearn_threshold:.6f}")

    # ── Step 5: Save artefact ───────────────────────────────────────────────
    model_folder.mkdir(parents=True, exist_ok=True)
    bundle = {
        "isolation_forest":    iso_forest,
        "feature_names":       feature_names,
        "contamination":       contamination,
        "training_files":      used_files,
        "training_rows":       total_rows,
        "score_threshold":     score_threshold,
        "sklearn_threshold":   float(sklearn_threshold),
        "rf_imputer_medians":  rf_imputer.statistics_.copy(),
        "n_estimators":        N_ESTIMATORS,
        "random_state":        RANDOM_STATE,
    }
    joblib.dump(bundle, IF_MODEL_PATH)
    print(f"\n✓ Isolation Forest saved → {IF_MODEL_PATH}")
    print(f"  Training files : {used_files}")
    print(f"  Training rows  : {total_rows:,}")
    print(f"  Contamination  : {contamination}")
    print(f"  Score threshold: {score_threshold:.6f}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args():
    parser = argparse.ArgumentParser(
        description="Train an Isolation Forest anomaly detector (normal traffic only)."
    )
    parser.add_argument("--dataset-folder", type=Path, default=DATASET_FOLDER)
    parser.add_argument("--model-folder",   type=Path, default=MODEL_FOLDER)
    parser.add_argument("--contamination",  type=float, default=CONTAMINATION,
                        help=f"Expected anomaly fraction (default: {CONTAMINATION}).")
    parser.add_argument("--normal-row-cap", type=int,   default=NORMAL_ROW_CAP,
                        help=f"Max BENIGN rows per CSV (default: {NORMAL_ROW_CAP}).")
    return parser.parse_args()


def main():
    args = parse_args()
    if not (0.0 < args.contamination < 0.5):
        print("ERROR: --contamination must be between 0 and 0.5.", file=sys.stderr)
        return 2
    try:
        train_and_save(
            args.dataset_folder,
            args.model_folder,
            args.contamination,
            args.normal_row_cap,
        )
    except Exception as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
