"""Train and compare CIC-IDS2017 intrusion detectors with per-category metrics."""

import argparse
import json
import re
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    precision_recall_curve,
)
from sklearn.pipeline import Pipeline


RANDOM_STATE = 42
CHUNK_SIZE = 25_000
SAMPLES_PER_CLASS = 3_000
LABEL_COLUMN = "label"

# Attack categories mapped from raw CIC-IDS2017 label names
ATTACK_CATEGORY_MAP = {
    "dos hulk": "DoS",
    "dos goldeneye": "DoS",
    "dos slowloris": "DoS",
    "dos slowhttptest": "DoS",
    "heartbleed": "DoS",
    "ddos": "DDoS",
    "portscan": "PortScan",
    "ftp-patator": "BruteForce",
    "ssh-patator": "BruteForce",
    "web attack  brute force": "WebAttack",
    "web attack brute force": "WebAttack",
    "web attack  xss": "WebAttack",
    "web attack xss": "WebAttack",
    "web attack  sql injection": "WebAttack",
    "web attack sql injection": "WebAttack",
    "infiltration": "Infiltration",
    "bot": "Botnet",
}

TRAIN_FILE_NAMES = [
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
]
VALIDATION_FILE_NAME = "Friday-WorkingHours-Morning.pcap_ISCX.csv"
TEST_FILE_NAMES = [
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
]
CLASS_LABELS = ["Normal", "Attack"]
ID_COLUMNS = {
    "flow_id",
    "source_ip",
    "destination_ip",
    "src_ip",
    "dst_ip",
    "timestamp",
    "packet_id",
    "row_id",
    "index",
    "unnamed_0",
}


def clean_column_name(name):
    """Make a readable, consistent feature name from a CSV header."""
    name = re.sub(r"\.\d+$", "", str(name).strip())
    return re.sub(r"[^0-9a-zA-Z]+", "_", name).strip("_").lower()


def clean_frame_columns(frame):
    """Normalize names and remove duplicate columns created by repeated headers."""
    cleaned = [clean_column_name(name) for name in frame.columns]
    keep_positions = []
    seen = set()
    for position, name in enumerate(cleaned):
        if name and name not in seen:
            keep_positions.append(position)
            seen.add(name)
    frame = frame.iloc[:, keep_positions].copy()
    frame.columns = [cleaned[position] for position in keep_positions]
    return frame


def numeric_features(frame):
    """Convert feature values to numbers and turn invalid/infinite values into NaN."""
    feature_columns = [
        column
        for column in frame.columns
        if column != LABEL_COLUMN and column not in ID_COLUMNS
    ]
    features = frame[feature_columns].copy()
    for column in feature_columns:
        features[column] = pd.to_numeric(features[column], errors="coerce")
    return features.replace([np.inf, -np.inf], np.nan)


def map_attack_category(raw_label):
    """Map a raw CIC-IDS2017 label to a human-readable attack category."""
    if not raw_label or raw_label.upper() == "BENIGN":
        return None
    key = raw_label.strip().lower()
    for pattern, category in ATTACK_CATEGORY_MAP.items():
        if pattern in key:
            return category
    # Return a cleaned version of the raw label for unknown categories
    return re.sub(r"[^A-Za-z0-9 ]", " ", raw_label).strip().title()


def update_reservoir(reservoir, seen_count, new_rows, capacity, rng):
    """Keep a uniform bounded sample as each data chunk is read."""
    new_count = len(new_rows)
    if new_count == 0:
        return reservoir, seen_count

    total_seen = seen_count + new_count
    keep_count = min(capacity, total_seen)
    if seen_count == 0:
        updated = new_rows.sample(
            n=keep_count,
            random_state=int(rng.integers(0, np.iinfo(np.int32).max)),
        )
    else:
        old_count = int(rng.hypergeometric(seen_count, new_count, keep_count))
        new_pick_count = keep_count - old_count
        old_sample = reservoir.sample(
            n=old_count,
            random_state=int(rng.integers(0, np.iinfo(np.int32).max)),
        )
        new_sample = new_rows.sample(
            n=new_pick_count,
            random_state=int(rng.integers(0, np.iinfo(np.int32).max)),
        )
        updated = pd.concat([old_sample, new_sample], ignore_index=True)

    return updated, total_seen


def load_balanced_sample(csv_path, samples_per_class, *, require_both_classes=True):
    """Stream a CSV and retain a bounded, balanced sample of valid labels."""
    rng = np.random.default_rng(RANDOM_STATE)
    reservoirs = {"Normal": None, "Attack": None}
    seen = {"Normal": 0, "Attack": 0}
    invalid_label_rows = 0
    chunk_count = 0

    for chunk in pd.read_csv(csv_path, chunksize=CHUNK_SIZE, low_memory=True):
        chunk_count += 1
        chunk = clean_frame_columns(chunk)
        if LABEL_COLUMN not in chunk.columns:
            raise ValueError(f"Column 'Label' was not found in {csv_path.name}.")

        labels = chunk[LABEL_COLUMN].astype("string").str.strip()
        missing_labels = labels.isna() | labels.str.lower().isin(
            ["", "nan", "none", "null", "na", LABEL_COLUMN]
        )
        invalid_label_rows += int(missing_labels.sum())
        valid = chunk.loc[~missing_labels].copy()
        valid_labels = labels.loc[~missing_labels].str.upper()
        targets = valid_labels.map(
            lambda value: "Normal" if value == "BENIGN" else "Attack"
        )

        features = numeric_features(valid.drop(columns=[LABEL_COLUMN]))
        for target in ("Normal", "Attack"):
            class_rows = features.loc[targets.to_numpy() == target]
            reservoirs[target], seen[target] = update_reservoir(
                reservoirs[target],
                seen[target],
                class_rows,
                samples_per_class,
                rng,
            )

        if chunk_count == 1 or chunk_count % 10 == 0:
            print(
                f"  Read chunk {chunk_count}: "
                f"{seen['Normal']:,} normal and {seen['Attack']:,} attack rows seen."
            )

    if require_both_classes and any(count == 0 for count in seen.values()):
        raise ValueError(
            "The selected CSV must contain both BENIGN and attack labels. "
            f"Rows seen by class: {seen}"
        )

    sampled_frames = []
    for target in ("Normal", "Attack"):
        if reservoirs[target] is None:
            continue
        sample = reservoirs[target].copy()
        sample[LABEL_COLUMN] = target
        sampled_frames.append(sample)

    if not sampled_frames:
        raise ValueError(f"No valid labeled rows were found in {csv_path.name}.")

    data = pd.concat(sampled_frames, ignore_index=True)
    data = data.sample(frac=1, random_state=RANDOM_STATE).reset_index(drop=True)

    features = data.drop(columns=[LABEL_COLUMN])
    all_missing_columns = features.columns[features.isna().all()].tolist()
    if all_missing_columns:
        features = features.drop(columns=all_missing_columns)
        print(
            "Dropped feature columns with no usable numeric values: "
            + ", ".join(all_missing_columns)
        )
    if features.empty:
        raise ValueError("No usable numeric feature columns remain after cleaning.")

    targets = data[LABEL_COLUMN]
    if require_both_classes and targets.value_counts().min() < 2:
        raise ValueError("At least two sampled rows from each class are needed for training.")

    print(
        f"Kept {len(data):,} rows total "
        f"({(targets == 'Normal').sum():,} normal, "
        f"{(targets == 'Attack').sum():,} attack)."
    )
    if invalid_label_rows:
        print(f"Skipped {invalid_label_rows:,} rows with missing/invalid labels.")
    print(f"Using {features.shape[1]} numeric feature(s).")
    return features, targets


def resolve_named_files(dataset_folder, file_names):
    """Find every configured CSV by basename and fail when one is unavailable."""
    candidates = {
        path.name.lower(): path
        for path in Path(dataset_folder).rglob("*.csv")
    }
    missing = [name for name in file_names if name.lower() not in candidates]
    if missing:
        raise FileNotFoundError(
            "Required dataset file(s) were not found: " + ", ".join(missing)
        )
    return [candidates[name.lower()] for name in file_names]


def collect_labeled_scores(csv_path, model, feature_names):
    """Predict attack probabilities and labels from a labeled CSV in chunks."""
    header = clean_frame_columns(pd.read_csv(csv_path, nrows=0))
    if LABEL_COLUMN not in header.columns:
        raise ValueError(f"{csv_path.name} has no Label column.")
    missing = [name for name in feature_names if name not in header.columns]
    if missing:
        raise ValueError(
            f"{csv_path.name} is missing required feature(s): "
            + ", ".join(missing[:8])
        )

    expected_columns = header.columns.tolist()
    targets_by_chunk = []
    scores_by_chunk = []
    raw_labels_by_chunk = []
    invalid_label_rows = 0
    usable_values = {name: 0 for name in feature_names}
    classes = [str(value) for value in model.classes_]
    if "Attack" not in classes:
        raise ValueError("The trained model has no Attack class.")
    attack_index = classes.index("Attack")

    for chunk in pd.read_csv(csv_path, chunksize=CHUNK_SIZE, low_memory=True):
        chunk = clean_frame_columns(chunk)
        if chunk.columns.tolist() != expected_columns:
            raise ValueError(f"The column layout changed while reading {csv_path.name}.")

        labels = chunk[LABEL_COLUMN].astype("string").str.strip()
        invalid = labels.isna() | labels.str.lower().isin(
            ["", "nan", "none", "null", "na", LABEL_COLUMN]
        )
        invalid_label_rows += int(invalid.sum())
        if invalid.all():
            continue

        valid = chunk.loc[~invalid]
        valid_labels = labels.loc[~invalid].str.upper()
        targets = valid_labels.map(
            lambda value: "Normal" if value == "BENIGN" else "Attack"
        )
        raw_labels_by_chunk.append(labels.loc[~invalid].to_numpy())
        features = numeric_features(valid.drop(columns=[LABEL_COLUMN])).reindex(
            columns=feature_names
        )
        for name in feature_names:
            usable_values[name] += int(features[name].notna().sum())

        probabilities = model.predict_proba(features)
        targets_by_chunk.append(targets.to_numpy())
        scores_by_chunk.append(probabilities[:, attack_index])

    if not targets_by_chunk:
        raise ValueError(f"{csv_path.name} has no usable labeled traffic rows.")
    unusable = [name for name, count in usable_values.items() if count == 0]
    if unusable:
        raise ValueError(
            f"{csv_path.name} has no numeric values for required feature(s): "
            + ", ".join(unusable[:8])
        )

    return (
        np.concatenate(targets_by_chunk),
        np.concatenate(scores_by_chunk),
        np.concatenate(raw_labels_by_chunk),
        invalid_label_rows,
    )


def metrics_at_threshold(targets, attack_scores, threshold):
    """Compute binary metrics using a chosen attack-probability threshold."""
    predictions = np.where(attack_scores >= threshold, "Attack", "Normal")
    matrix = confusion_matrix(targets, predictions, labels=CLASS_LABELS)
    true_normal, false_attack = matrix[0]
    false_normal, true_attack = matrix[1]
    accuracy = float((true_normal + true_attack) / len(targets))
    precision = float(
        true_attack / (true_attack + false_attack) if true_attack + false_attack else 0.0
    )
    recall = float(
        true_attack / (true_attack + false_normal) if true_attack + false_normal else 0.0
    )
    f1 = float(
        2 * precision * recall / (precision + recall) if precision + recall else 0.0
    )
    false_positive_rate = float(
        false_attack / (false_attack + true_normal) if false_attack + true_normal else 0.0
    )
    return {
        "accuracy": accuracy,
        "attack_precision": precision,
        "attack_recall": recall,
        "attack_f1": f1,
        "false_positive_rate": false_positive_rate,
        "confusion_matrix": matrix.tolist(),
    }


def per_category_metrics(targets, attack_scores, raw_labels, threshold):
    """Break down attack detection performance by attack category."""
    predictions = np.where(attack_scores >= threshold, "Attack", "Normal")
    categories = {}
    for raw, target, pred in zip(raw_labels, targets, predictions):
        if target != "Attack":
            continue
        category = map_attack_category(str(raw)) or "Unknown"
        if category not in categories:
            categories[category] = {"detected": 0, "missed": 0, "total": 0}
        categories[category]["total"] += 1
        if pred == "Attack":
            categories[category]["detected"] += 1
        else:
            categories[category]["missed"] += 1
    result = {}
    for cat, counts in sorted(categories.items()):
        total = counts["total"]
        detected = counts["detected"]
        result[cat] = {
            "total": total,
            "detected": detected,
            "missed": counts["missed"],
            "recall": round(detected / total, 4) if total else 0.0,
        }
    return result


def tune_attack_threshold(targets, attack_scores):
    """Choose the validation threshold that maximizes attack-class F1."""
    binary_targets = targets == "Attack"
    if binary_targets.all() or not binary_targets.any():
        raise ValueError(
            "The validation file must contain both Normal and Attack labels."
        )
    precision, recall, thresholds = precision_recall_curve(binary_targets, attack_scores)
    f1_scores = (
        2 * precision[:-1] * recall[:-1]
        / np.maximum(precision[:-1] + recall[:-1], np.finfo(float).eps)
    )
    best_index = max(
        range(len(thresholds)),
        key=lambda index: (
            float(f1_scores[index]),
            float(recall[index]),
            -float(thresholds[index]),
        ),
    )
    return float(thresholds[best_index])


def build_model_candidates():
    """Return comparable tree models using the same median-imputation pipeline."""
    return {
        "RandomForestClassifier": RandomForestClassifier(
            n_estimators=150,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=RANDOM_STATE,
            n_jobs=-1,
        ),
        "ExtraTreesClassifier": ExtraTreesClassifier(
            n_estimators=150,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=RANDOM_STATE,
            n_jobs=-1,
        ),
    }


def get_feature_importances(model, feature_names, top_n=20):
    """Extract top feature importances from the trained pipeline."""
    classifier = getattr(model, "named_steps", {}).get("classifier", model)
    importances = getattr(classifier, "feature_importances_", None)
    if importances is None:
        return []
    ranked = sorted(
        zip(feature_names, importances.tolist()),
        key=lambda x: x[1],
        reverse=True,
    )[:top_n]
    return [{"feature": name, "importance": round(imp, 6)} for name, imp in ranked]


def train_and_save(dataset_folder, model_folder, samples_per_class):
    training_files = resolve_named_files(dataset_folder, TRAIN_FILE_NAMES)
    validation_file = resolve_named_files(dataset_folder, [VALIDATION_FILE_NAME])[0]
    test_files = resolve_named_files(dataset_folder, TEST_FILE_NAMES)

    print("Preparing balanced samples from training files...")
    training_frames = []
    for csv_path in training_files:
        features, targets = load_balanced_sample(
            csv_path, samples_per_class, require_both_classes=False
        )
        features[LABEL_COLUMN] = targets
        training_frames.append(features)
        print(
            f"  {csv_path.name}: {len(features):,} sampled row(s), "
            f"{int((targets == 'Attack').sum()):,} attack"
        )

    training_data = pd.concat(training_frames, ignore_index=True, sort=False)
    features = training_data.drop(columns=[LABEL_COLUMN])
    all_missing = features.columns[features.isna().all()].tolist()
    if all_missing:
        features = features.drop(columns=all_missing)
    if features.empty:
        raise ValueError("No usable numeric features remain for training.")
    targets = training_data[LABEL_COLUMN]
    if set(targets.unique()) != {"Normal", "Attack"}:
        raise ValueError("The combined training files must contain both classes.")
    if targets.value_counts().min() < 2:
        raise ValueError("At least two training examples per class are required.")

    feature_names = features.columns.tolist()
    print(
        f"Training rows: {len(features):,} "
        f"({int((targets == 'Normal').sum()):,} normal, "
        f"{int((targets == 'Attack').sum()):,} attack)"
    )
    print(f"Using {len(feature_names)} numeric flow feature(s).")

    validation_targets_for_threshold = None
    validation_scores_by_model = {}
    candidate_models = build_model_candidates()

    for model_name, classifier in candidate_models.items():
        print(f"\nTraining {model_name}...")
        model = Pipeline(
            steps=[
                ("imputer", SimpleImputer(strategy="median")),
                ("classifier", classifier),
            ]
        )
        model.fit(features, targets)
        validation_targets, validation_scores, validation_raw_labels, invalid_rows = (
            collect_labeled_scores(validation_file, model, feature_names)
        )
        if validation_targets_for_threshold is None:
            validation_targets_for_threshold = validation_targets
        elif not np.array_equal(validation_targets_for_threshold, validation_targets):
            raise ValueError("Validation labels changed between model runs.")

        threshold = tune_attack_threshold(validation_targets, validation_scores)
        validation_metrics = metrics_at_threshold(
            validation_targets, validation_scores, threshold
        )
        validation_scores_by_model[model_name] = {
            "model": model,
            "threshold": threshold,
            "metrics": validation_metrics,
            "invalid_label_rows": invalid_rows,
            "raw_labels": validation_raw_labels,
        }
        print(
            f"  Validation attack F1: {validation_metrics['attack_f1']:.4f}; "
            f"recall: {validation_metrics['attack_recall']:.4f}; "
            f"threshold: {threshold:.4f}"
        )

    selected_name = max(
        validation_scores_by_model,
        key=lambda name: (
            validation_scores_by_model[name]["metrics"]["attack_f1"],
            validation_scores_by_model[name]["metrics"]["attack_recall"],
            validation_scores_by_model[name]["metrics"]["attack_precision"],
        ),
    )
    selected = validation_scores_by_model[selected_name]
    model = selected["model"]
    attack_threshold = selected["threshold"]
    print(
        f"\nSelected {selected_name} by validation attack F1 "
        f"(threshold {attack_threshold:.4f})."
    )

    test_results = {}
    combined_targets = []
    combined_scores = []
    combined_raw_labels = []
    for csv_path in test_files:
        print(f"Testing on held-out file: {csv_path.name}")
        test_targets, test_scores, test_raw_labels, invalid_rows = collect_labeled_scores(
            csv_path, model, feature_names
        )
        metrics = metrics_at_threshold(test_targets, test_scores, attack_threshold)
        cat_metrics = per_category_metrics(
            test_targets, test_scores, test_raw_labels, attack_threshold
        )
        test_results[csv_path.name] = {
            "rows_tested": int(len(test_targets)),
            "invalid_label_rows": invalid_rows,
            "per_category": cat_metrics,
            **metrics,
        }
        combined_targets.append(test_targets)
        combined_scores.append(test_scores)
        combined_raw_labels.append(test_raw_labels)

    all_test_targets = np.concatenate(combined_targets)
    all_test_scores = np.concatenate(combined_scores)
    all_test_raw_labels = np.concatenate(combined_raw_labels)
    combined_metrics = metrics_at_threshold(all_test_targets, all_test_scores, attack_threshold)
    combined_category_metrics = per_category_metrics(
        all_test_targets, all_test_scores, all_test_raw_labels, attack_threshold
    )

    # Full classification report for all classes
    all_predictions = np.where(all_test_scores >= attack_threshold, "Attack", "Normal")
    class_report = classification_report(
        all_test_targets, all_predictions, labels=CLASS_LABELS, output_dict=True
    )

    comparison = {
        name: {
            "threshold": result["threshold"],
            "validation_metrics": result["metrics"],
        }
        for name, result in validation_scores_by_model.items()
    }

    top_features = get_feature_importances(model, feature_names, top_n=20)

    results = {
        "training_files": [path.name for path in training_files],
        "training_rows": int(len(features)),
        "validation_file": validation_file.name,
        "validation_invalid_label_rows": selected["invalid_label_rows"],
        "validation_threshold": attack_threshold,
        "selected_model": selected_name,
        "model_comparison": comparison,
        "test_files": [path.name for path in test_files],
        "test_results": test_results,
        "combined_test_metrics": {
            "rows_tested": int(len(all_test_targets)),
            **combined_metrics,
        },
        "combined_category_metrics": combined_category_metrics,
        "classification_report": class_report,
        "feature_count": len(feature_names),
        "feature_names": feature_names,
        "top_feature_importances": top_features,
        "threshold_selection": "Maximum Attack F1 on the validation file",
        "supported_attack_categories": sorted(set(ATTACK_CATEGORY_MAP.values())),
    }

    model_folder.mkdir(parents=True, exist_ok=True)
    model_path = model_folder / "intrusion_detection_model.joblib"
    results_path = model_folder / "evaluation_results.json"
    matrix_path = model_folder / "confusion_matrix.csv"

    print("\nSaving selected model and held-out evaluation...")
    joblib.dump(
        {
            "model": model,
            "feature_names": feature_names,
            "target_classes": CLASS_LABELS,
            "attack_threshold": attack_threshold,
            "model_name": selected_name,
            "training_files": [path.name for path in training_files],
            "supported_attack_categories": sorted(set(ATTACK_CATEGORY_MAP.values())),
            "top_feature_importances": top_features,
        },
        model_path,
    )
    with results_path.open("w", encoding="utf-8") as results_file:
        json.dump(results, results_file, indent=2)
        results_file.write("\n")
    pd.DataFrame(
        combined_metrics["confusion_matrix"],
        index=pd.Index(CLASS_LABELS, name="actual"),
        columns=pd.Index(CLASS_LABELS, name="predicted"),
    ).to_csv(matrix_path)

    print("\nHeld-out test metrics:")
    for metric in ("accuracy", "attack_precision", "attack_recall", "attack_f1", "false_positive_rate"):
        print(f"  {metric.replace('_', ' ').title()}: {combined_metrics[metric]:.4f}")
    print("\nPer-category attack recall:")
    for cat, stats in combined_category_metrics.items():
        print(f"  {cat}: {stats['recall']:.4f} ({stats['detected']}/{stats['total']})")
    print("\nConfusion matrix (rows=actual, columns=predicted):")
    print(
        pd.DataFrame(
            combined_metrics["confusion_matrix"],
            index=CLASS_LABELS,
            columns=CLASS_LABELS,
        ).to_string()
    )
    print(f"\nModel saved: {model_path.name}")
    print(f"Evaluation saved: {results_path.name}")
    print(f"Confusion matrix saved: {matrix_path.name}")


def parse_args():
    project_folder = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="Train a binary CIC-IDS2017 intrusion detection model."
    )
    parser.add_argument(
        "--samples-per-class",
        type=int,
        default=SAMPLES_PER_CLASS,
        help=f"Maximum rows per class per training file (default: {SAMPLES_PER_CLASS}).",
    )
    parser.add_argument(
        "--dataset-folder",
        type=Path,
        default=project_folder / "dataset",
        help="Folder containing CIC-IDS2017 CSV files.",
    )
    parser.add_argument(
        "--model-folder",
        type=Path,
        default=project_folder / "models",
        help="Folder where the model and evaluation files are saved.",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    if args.samples_per_class < 2:
        print("ERROR: --samples-per-class must be at least 2.", file=sys.stderr)
        return 2

    try:
        train_and_save(args.dataset_folder, args.model_folder, args.samples_per_class)
    except Exception as error:
        print(f"\nERROR: Training failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
