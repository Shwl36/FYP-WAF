"""
train.py
--------
Trains an Isolation Forest model on the collected normal browsing data
and saves both the trained model and the StandardScaler to disk.

Run this once after collecting at least 50 rows in normal_traffic.csv.
Re-run any time you add more training data and want to refresh the model.

Usage:
    python3 train.py

Requirements:
    pip install scikit-learn pandas joblib numpy
"""

import os
import sys
import pandas as pd
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

# features.py lives in the same directory — make sure it can be imported
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import features as feat

# ── Configuration ──────────────────────────────────────────────────────────────
CSV_PATH    = os.path.join(os.path.dirname(__file__), "data", "normal_traffic.csv")
MODEL_PATH  = os.path.join(os.path.dirname(__file__), "model", "isolation_forest.pkl")
SCALER_PATH = os.path.join(os.path.dirname(__file__), "model", "scaler.pkl")

# contamination = expected proportion of borderline-anomalous rows in normal data.
# 0.03 means the model treats roughly 3% of training rows as slightly unusual.
# Lower values make the model more lenient, higher values make it more strict.
# Reduced from 0.05 to 0.03 after observing borderline false positives during
# normal browsing — pushes the decision threshold from ~-0.50 to ~-0.55.
CONTAMINATION = 0.03

# random_state fixes the random seed so training gives identical results every run.
# Important for reproducibility — your FYP results must be repeatable.
RANDOM_STATE = 42

# n_estimators = number of isolation trees in the forest.
# 100 is the sklearn default and works well for most prototypes.
# More trees = better accuracy but slower training and prediction.
N_ESTIMATORS = 100


# ── Step 1: Load the CSV ───────────────────────────────────────────────────────
# pandas read_csv loads the file into a DataFrame.
# Each row = one 60-second window snapshot collected by export_session.py.
# Each column = one of the 8 features defined in features.py.
def load_data(path):
    if not os.path.isfile(path):
        print(f"[ERROR] CSV file not found: {path}")
        print("Run export_session.py first to collect at least 50 training rows.")
        exit(1)

    df = pd.read_csv(path)
    print(f"[OK] Loaded dataset: {len(df)} rows, {len(df.columns)} columns")
    return df


# ── Step 2: Validate columns ───────────────────────────────────────────────────
# Compares CSV columns against features.FEATURE_ORDER.
# A column mismatch means the CSV was collected by a different version
# of features.py — training on it would produce a model that does not
# match what app.py serves at runtime.
def validate_columns(df):
    actual = list(df.columns)
    expected = feat.FEATURE_ORDER

    if actual != expected:
        print(f"[ERROR] CSV columns do not match the feature schema.")
        print(f"        Expected : {expected}")
        print(f"        Got      : {actual}")
        print(f"Recollect training data with the current version of features.py.")
        exit(1)

    print(f"[OK] Column schema verified against features.FEATURE_ORDER")

    if len(df) < 50:
        print(f"[WARN] Only {len(df)} rows — recommend at least 50 before training.")
        print(f"       Model may overfit or generalise poorly with so little data.")
    else:
        print(f"[OK] Row count {len(df)} is sufficient for training.")


# ── Step 3: Print dataset summary ─────────────────────────────────────────────
# Prints min/max/mean/std per feature so you can spot obvious problems:
#   - features that are all zero (no variation)
#   - features with one row that is wildly different (outlier collected by mistake)
#   - features with the wrong order of magnitude (something miscalculated)
def print_summary(df):
    print(f"\n[OK] Feature summary:")
    print(df.describe().round(4).to_string())


# ── Step 4: Scale the features ────────────────────────────────────────────────
# Our 8 features span very different value ranges:
#   - total_requests_in_window  : 1 to 100+
#   - business_action_ratio     : 0.0 to 1.0
#   - avg_inter_request_ms      : 50 to 5000
#   - endpoint_entropy          : 0.0 to 4.0
#
# Without scaling, the random splits inside Isolation Forest would be biased
# toward features with larger ranges (avg_inter_request_ms dominating, ratios
# barely contributing). StandardScaler rescales every feature to mean=0, std=1.
#
# fit_transform() does two things at once:
#   fit()       — calculate mean and std for each column from this data
#   transform() — apply normalization using those calculated values
#
# The scaler is saved separately so app.py applies the SAME normalization
# at prediction time. Live data MUST go through the same scaler that was
# fit on training data — never refit at prediction time.
def scale_data(df):
    scaler = StandardScaler()
    data_scaled = scaler.fit_transform(df)
    print(f"\n[OK] Features scaled with StandardScaler (mean=0, std=1)")
    return data_scaled, scaler


# ── Step 5: Train the Isolation Forest ────────────────────────────────────────
# Isolation Forest builds random decision trees that split the data.
# Normal points need many splits to isolate (they blend in with the crowd).
# Anomalies need very few splits (they stand out and get separated quickly).
#
# The model only learns what NORMAL looks like — no attack data is needed.
# When prediction is called on a new point, it measures how easy it is to
# isolate. Easy to isolate = anomaly.
def train_model(data_scaled):
    print(f"\n[OK] Training Isolation Forest...")
    print(f"     contamination = {CONTAMINATION}")
    print(f"     random_state  = {RANDOM_STATE}")
    print(f"     n_estimators  = {N_ESTIMATORS}")
    print(f"     training rows = {len(data_scaled)}")

    model = IsolationForest(
        contamination=CONTAMINATION,
        random_state=RANDOM_STATE,
        n_estimators=N_ESTIMATORS,
    )

    model.fit(data_scaled)

    print(f"[OK] Model trained successfully.")
    return model


# ── Step 6: Save both model and scaler ────────────────────────────────────────
# joblib.dump() serializes Python objects to .pkl files.
# Both files MUST be saved together as a matched pair.
# app.py loads both — using a scaler with a different model produces nonsense.
def save_artifacts(model, scaler):
    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)

    joblib.dump(model, MODEL_PATH)
    print(f"[OK] Model saved  : {MODEL_PATH}")

    joblib.dump(scaler, SCALER_PATH)
    print(f"[OK] Scaler saved : {SCALER_PATH}")


# ── Step 7: Sanity check ──────────────────────────────────────────────────────
# Runs predictions on the training data itself to verify the model behaves
# as expected.
#
# Isolation Forest sklearn convention:
#    1  = normal (inlier)
#   -1  = anomaly (outlier)
#
# Since we trained on normal data, most rows should come back as 1.
# The contamination setting (0.05) means roughly 5% will be flagged as
# anomalies even in normal data — this is expected and intentional.
#
# Anomaly rate much higher than 10% → dataset has inconsistent rows
# (likely some attack-like rows got into your CSV accidentally)
def sanity_check(model, data_scaled):
    print(f"\n[OK] Running sanity check on training data...")

    predictions = model.predict(data_scaled)
    scores      = model.score_samples(data_scaled)

    total       = len(predictions)
    normal      = sum(1 for p in predictions if p == 1)
    anomaly     = sum(1 for p in predictions if p == -1)
    anomaly_pct = round(anomaly / total * 100, 1)

    print(f"     Total rows  : {total}")
    print(f"     Normal  (1) : {normal}")
    print(f"     Anomaly (-1): {anomaly} ({anomaly_pct}%)")
    print(f"     Score range : {scores.min():.4f} to {scores.max():.4f}")
    print(f"     Score mean  : {scores.mean():.4f}")

    if anomaly_pct <= 10:
        print(f"\n[OK] Sanity check passed — anomaly rate {anomaly_pct}% is within expected range.")
    else:
        print(f"\n[WARN] Anomaly rate {anomaly_pct}% is higher than expected.")
        print(f"       Inspect your CSV for rows that look unusual compared to the rest.")
        print(f"       Recollect or remove those rows before retraining.")


# ── Main ───────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 50)
    print("WAF Isolation Forest Trainer")
    print("=" * 50)

    df = load_data(CSV_PATH)
    validate_columns(df)
    print_summary(df)

    data_scaled, scaler = scale_data(df)
    model               = train_model(data_scaled)
    save_artifacts(model, scaler)
    sanity_check(model, data_scaled)

    print("\n[DONE] Training complete.")
    print("Next step: docker compose restart ml-service")
    print("           Once restarted, app.py will load the new model and serve predictions.")
