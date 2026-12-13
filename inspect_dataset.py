
import pandas as pd
from pathlib import Path

# Find the dataset folder
dataset_folder = Path("dataset")

# Find all CSV files inside dataset and its subfolders
csv_files = list(dataset_folder.rglob("*.csv"))

print("CSV files found:", len(csv_files))

if not csv_files:
    print("No CSV files found. Check your dataset folder.")
else:
    print("\nCSV files:")
    for file in csv_files:
        print("-", file.name)

    # Inspect the first CSV file
    file_path = csv_files[0]

    print("\nInspecting file:", file_path.name)

    # Read only 5 rows to avoid loading a large file
    df = pd.read_csv(file_path, nrows=5)

    # Remove extra spaces from column names
    df.columns = df.columns.str.strip()

    print("\nColumn names:")
    print(df.columns.tolist())

    print("\nFirst 5 rows:")
    print(df.head())

    # Find the label column
    label_columns = [
        column for column in df.columns
        if column.lower() == "label"
    ]

    if label_columns:
        print("\nTraffic labels in these 5 rows:")
        print(df[label_columns[0]])
    else:
        print("\nLabel column not found in this file.")
