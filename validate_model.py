"""Evaluate the saved intrusion model on a separate CIC-IDS2017 CSV file."""

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix

# Reuse the training script's column and numeric-value preprocessing exactly.
from train_model import ID_COLUMNS, LABEL_COLUMN, clean_frame_columns, numeric_features


PROJECT_FOLDER = Path(__file__).resolve().parent
MODEL_FOLDER = PROJECT_FOLDER / "models"
DATASET_FOLDER = PROJECT_FOLDER / "dataset"
MODEL_PATH = MODEL_FOLDER / "intrusion_detection_model.joblib"
TRAINING_RESULTS_PATH = MODEL_FOLDER / "evaluation_results.json"
CHUNK_SIZE = 25_000
CLASS_LABELS = ["Normal", "Attack"]
INVALID_LABELS = ["", "nan", "none", "null", "na", LABEL_COLUMN]


def get_evaluation_splits():
    """Read training and held-out test filenames recorded during training."""
    if not TRAINING_RESULTS_PATH.is_file():
        raise FileNotFoundError(
            "The training evaluation file is missing: "
            "models/evaluation_results.json"
        )

    with TRAINING_RESULTS_PATH.open("r", encoding="utf-8") as results_file:
        results = json.load(results_file)

    training_file_names = results.get("training_files")
    test_file_names = results.get("test_files")
    if (
        not isinstance(training_file_names, list)
        or not training_file_names
        or not all(isinstance(name, str) and name for name in training_file_names)
    ):
        raise ValueError(
            "models/evaluation_results.json does not identify the training files."
        )
    if (
        not isinstance(test_file_names, list)
        or not test_file_names
        or not all(isinstance(name, str) and name for name in test_file_names)
    ):
        raise ValueError(
            "models/evaluation_results.json does not identify the held-out test files."
        )
    return training_file_names, test_file_names


def select_test_files(training_file_names, test_file_names):
    """Resolve held-out test CSVs and reject any training/test overlap."""
    training_names = {name.lower() for name in training_file_names}
    if any(name.lower() in training_names for name in test_file_names):
        raise ValueError(
            "A held-out test file is also listed as a training file."
        )
    candidates = {
        path.name.lower(): path
        for path in DATASET_FOLDER.rglob("*.csv")
    }
    missing = [name for name in test_file_names if name.lower() not in candidates]
    if missing:
        raise FileNotFoundError(
            "Held-out test file(s) not found in the dataset folder: "
            + ", ".join(missing)
        )
    return [candidates[name.lower()] for name in test_file_names]


def read_model():
    """Load the saved bundle and check that it contains the expected fields."""
    if not MODEL_PATH.is_file():
        raise FileNotFoundError(
            "The saved model was not found: "
            "models/intrusion_detection_model.joblib"
        )

    bundle = joblib.load(MODEL_PATH)
    if not isinstance(bundle, dict):
        raise ValueError("The saved model file is not a model bundle.")

    model = bundle.get("model")
    feature_names = bundle.get("feature_names")
    if not callable(getattr(model, "predict", None)):
        raise ValueError("The saved model bundle does not contain a usable model.")
    if not isinstance(feature_names, list) or not feature_names:
        raise ValueError("The saved model bundle has no required feature names.")
    if not all(isinstance(name, str) for name in feature_names):
        raise ValueError("The saved model contains an invalid feature-name list.")
    attack_threshold = bundle.get("attack_threshold", 0.5)
    if (
        isinstance(attack_threshold, bool)
        or not isinstance(attack_threshold, (int, float))
        or not 0.0 <= attack_threshold <= 1.0
    ):
        raise ValueError("The saved model bundle has an invalid attack threshold.")
    if not callable(getattr(model, "predict_proba", None)):
        raise ValueError("The saved model does not provide attack probabilities.")
    model_name = bundle.get("model_name")
    if not isinstance(model_name, str) or not model_name:
        classifier = getattr(model, "named_steps", {}).get("classifier", model)
        model_name = type(classifier).__name__
    return model, feature_names, float(attack_threshold), model_name


def check_feature_schema(validation_file, feature_names):
    """Fail before scoring if required model columns are absent."""
    header = clean_frame_columns(pd.read_csv(validation_file, nrows=0))
    if LABEL_COLUMN not in header.columns:
        raise ValueError(
            f"{validation_file.name} has no column named 'Label' after cleaning."
        )

    available = [
        column
        for column in header.columns
        if column != LABEL_COLUMN and column not in ID_COLUMNS
    ]
    missing = [name for name in feature_names if name not in available]
    if missing:
        raise ValueError(
            "Validation CSV is missing required model feature(s): "
            + ", ".join(missing)
        )

    extra = [name for name in available if name not in feature_names]
    if extra:
        print(
            "Ignoring validation feature(s) not used during training: "
            + ", ".join(extra)
        )
    return header.columns.tolist()


def evaluate_file(validation_file, model, feature_names, attack_threshold):
    """Stream the validation CSV and accumulate metrics without loading it all."""
    expected_columns = check_feature_schema(validation_file, feature_names)
    confusion = np.zeros((len(CLASS_LABELS), len(CLASS_LABELS)), dtype=np.int64)
    rows_read = 0
    rows_tested = 0
    invalid_label_rows = 0
    chunk_count = 0
    missing_value_counts = {name: 0 for name in feature_names}
    usable_value_counts = {name: 0 for name in feature_names}

    # Keep memory use bounded even when validating the full, large CSV.
    for chunk in pd.read_csv(validation_file, chunksize=CHUNK_SIZE, low_memory=True):
        chunk_count += 1
        rows_read += len(chunk)
        chunk = clean_frame_columns(chunk)
        if chunk.columns.tolist() != expected_columns:
            raise ValueError(
                "The CSV column layout changed while it was being read; "
                "validation stopped."
            )

        labels = chunk[LABEL_COLUMN].astype("string").str.strip()
        invalid_labels = labels.isna() | labels.str.lower().isin(INVALID_LABELS)
        invalid_label_rows += int(invalid_labels.sum())
        valid_labels = labels.loc[~invalid_labels].str.upper()
        # Match training: BENIGN is Normal; every other non-empty label is Attack.
        targets = valid_labels.map(
            lambda value: "Normal" if value == "BENIGN" else "Attack"
        )
        valid_rows = chunk.loc[~invalid_labels]
        if valid_rows.empty:
            continue

        # These are the same conversions and infinity handling used for training.
        features = numeric_features(valid_rows.drop(columns=[LABEL_COLUMN]))
        features = features.reindex(columns=feature_names)
        for name in feature_names:
            missing_value_counts[name] += int(features[name].isna().sum())
            usable_value_counts[name] += int(features[name].notna().sum())

        classes = [str(value) for value in model.classes_]
        if "Attack" not in classes:
            raise ValueError("The saved model has no Attack class.")
        attack_index = classes.index("Attack")
        attack_scores = model.predict_proba(features)[:, attack_index]
        predictions = np.where(
            attack_scores >= attack_threshold, "Attack", "Normal"
        )
        confusion += confusion_matrix(
            targets,
            predictions,
            labels=CLASS_LABELS,
        )
        rows_tested += len(targets)

        if chunk_count == 1 or chunk_count % 10 == 0:
            print(
                f"  Evaluated {rows_tested:,} rows "
                f"({chunk_count} chunk(s))..."
            )

    if rows_tested == 0:
        raise ValueError("The validation CSV contained no rows with valid labels.")

    unusable = [
        name for name, count in usable_value_counts.items() if count == 0
    ]
    if unusable:
        raise ValueError(
            "These required model features have no usable numeric values in the "
            "validation file: "
            + ", ".join(unusable)
        )

    return (
        confusion,
        rows_read,
        rows_tested,
        invalid_label_rows,
        missing_value_counts,
    )


def print_results(
    validation_file,
    training_file_names,
    attack_threshold,
    confusion,
    rows_read,
    rows_tested,
    invalid_label_rows,
    missing_value_counts,
):
    """Print the held-out-file metrics and explain any median imputation."""
    true_normal, false_attack = confusion[0]
    false_normal, true_attack = confusion[1]
    correct = true_normal + true_attack
    accuracy = correct / rows_tested
    precision = (
        true_attack / (true_attack + false_attack)
        if true_attack + false_attack
        else 0.0
    )
    recall = (
        true_attack / (true_attack + false_normal)
        if true_attack + false_normal
        else 0.0
    )
    f1_score = (
        2 * precision * recall / (precision + recall)
        if precision + recall
        else 0.0
    )

    print("\nTraining files: " + ", ".join(training_file_names))
    print(f"Held-out test file: {validation_file.name}")
    print(f"Attack probability threshold: {attack_threshold:.4f}")
    print(f"Rows read: {rows_read:,}")
    print(f"Rows tested: {rows_tested:,}")
    if invalid_label_rows:
        print(f"Rows skipped due to missing/invalid labels: {invalid_label_rows:,}")
    print(f"Accuracy: {accuracy:.4f}")
    print(f"Precision (Attack): {precision:.4f}")
    print(f"Recall (Attack): {recall:.4f}")
    print(f"F1-score (Attack): {f1_score:.4f}")
    false_positive_rate = (
        false_attack / (false_attack + true_normal)
        if false_attack + true_normal
        else 0.0
    )
    print(f"False-positive rate: {false_positive_rate:.4f}")
    print("Confusion matrix (rows=actual, columns=predicted):")
    print(
        pd.DataFrame(
            confusion,
            index=pd.Index(CLASS_LABELS, name="actual"),
            columns=pd.Index(CLASS_LABELS, name="predicted"),
        ).to_string()
    )

    imputed_values = {
        name: count
        for name, count in missing_value_counts.items()
        if count > 0
    }
    if imputed_values:
        print(
            "\nSome feature cells were missing, invalid, or infinite. "
            "The saved pipeline replaced these using medians learned from "
            "training data:"
        )
        for name, count in imputed_values.items():
            print(f"  {name}: {count:,} cell(s)")
    else:
        print("\nNo missing, invalid, or infinite model feature values were found.")


def main():
    try:
        training_file_names, test_file_names = get_evaluation_splits()
        test_files = select_test_files(training_file_names, test_file_names)
        model, feature_names, attack_threshold, model_name = read_model()

        print(f"Loaded {model_name}; no retraining will be performed.")
        print(f"Using {len(feature_names)} required model feature(s).")
        for test_file in test_files:
            print(f"\nEvaluating held-out file: {test_file.name}")
            results = evaluate_file(
                test_file,
                model,
                feature_names,
                attack_threshold,
            )
            print_results(
                test_file,
                training_file_names,
                attack_threshold,
                *results,
            )
    except Exception as error:
        print(f"\nERROR: Validation failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
