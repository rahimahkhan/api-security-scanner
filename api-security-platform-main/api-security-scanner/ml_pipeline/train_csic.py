"""Train Layer-2/3 models on response-differential telemetry.

Trains on ml_pipeline/datasets/response_diff_v1.csv (built by
build_response_dataset.py), whose features come from the single canonical
implementation in ml_pipeline/feature_extractor.py (schema response-diff-13-v1).

Artifacts written to the models directory:
  isolation_forest.pkl    — IsolationForest trained on BENIGN rows only
  feature_scaler.pkl      — StandardScaler fit on benign rows
  iforest_calibration.json — {"decision_q05", "decision_std"} of the benign
      training decision_function values; anchors the anomaly-score sigmoid
      at the model's own contamination quantile (see detection/ml_model.py)
  tabular_ranker.pkl      — calibrated LogisticRegression, benign=0 / anomalous=1
  response_body_model.pkl — Layer-3 response-body text model (char n-gram
      TF-IDF + logistic regression) trained on real captured response
      bodies (see train_response_body_model.py)

Note: the feature autoencoder step was removed 2026-11-29 with the
autoencoder itself (retrain-v4 measured it near chance). The response-body
LSTM step was replaced 2026-12-04 by the light TF-IDF body model: the
LSTM's torch runtime cost ~440 MB of resident memory at serving time;
train_response_lstm.py remains as an offline comparison only.

Run:  python ml_pipeline/train_csic.py [--data PATH] [--output DIR]
"""
import argparse
import json
import sys
from pathlib import Path
from typing import List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from config.settings import MODELS_DIR
from ml_pipeline.feature_extractor import FEATURE_KEYS, SCHEMA_VERSION
from ml_pipeline.train_response_body_model import train_response_body_model

DEFAULT_DATA = ROOT_DIR / "ml_pipeline" / "datasets" / "response_diff_v1.csv"


def train_pipeline(data_path: Path, output_dir: Path):
    output_dir.mkdir(parents=True, exist_ok=True)

    if not data_path.exists():
        raise FileNotFoundError(
            f"Dataset not found at {data_path}. Build it first with: "
            "python ml_pipeline/build_response_dataset.py"
        )
    df = pd.read_csv(data_path)
    for key in FEATURE_KEYS:
        if key not in df.columns:
            df[key] = 0.0
    if "label" not in df.columns:
        raise ValueError("Dataset has no 'label' column (0 benign / 1 anomalous).")

    x = df[FEATURE_KEYS].values.astype(float)
    y = df["label"].values.astype(int)
    benign = x[y == 0]
    print(f"[+] Dataset: {len(x)} rows ({len(benign)} benign, {len(x) - len(benign)} anomalous), "
          f"schema={SCHEMA_VERSION}")

    # 1. Isolation Forest on benign only (novelty detection)
    print("[+] Training Isolation Forest on benign responses...")
    iso_scaler = StandardScaler()
    scaled_benign = iso_scaler.fit_transform(benign)
    iso_forest = IsolationForest(n_estimators=200, contamination=0.05, random_state=42)
    iso_forest.fit(scaled_benign)
    joblib.dump(iso_forest, output_dir / "isolation_forest.pkl")
    joblib.dump(iso_scaler, output_dir / "feature_scaler.pkl")

    # Calibration: decision_function distribution on benign train data.
    # The serving sigmoid is anchored at the 5th percentile (the contamination
    # quantile), so ~5% of benign traffic scores > 0.5 — matching the model.
    train_decisions = iso_forest.decision_function(scaled_benign)
    calibration = {
        "decision_q05": float(np.percentile(train_decisions, 5)),
        "decision_std": float(np.std(train_decisions) or 1.0),
        "decision_mean": float(np.mean(train_decisions)),
        "schema": SCHEMA_VERSION,
    }
    (output_dir / "iforest_calibration.json").write_text(json.dumps(calibration, indent=2))
    print(f"    calibration: q05={calibration['decision_q05']:.4f} "
          f"std={calibration['decision_std']:.4f} mean={calibration['decision_mean']:.4f}")

    # 2. Supervised tabular ranker (benign=0 / anomalous=1)
    print("[+] Training calibrated tabular ranker...")
    pipe = Pipeline([("scaler", StandardScaler()),
                     ("clf", LogisticRegression(max_iter=2000, random_state=42))])
    try:
        ranker = CalibratedClassifierCV(estimator=pipe, method="sigmoid", cv=3)
    except TypeError:  # older sklearn
        ranker = CalibratedClassifierCV(base_estimator=pipe, method="sigmoid", cv=3)
    ranker.fit(x, y)
    joblib.dump({"model": ranker, "feature_keys": FEATURE_KEYS}, output_dir / "tabular_ranker.pkl")

    # 3. Response-body model (Layer 3) — light TF-IDF + logistic regression
    # trained on real captured response bodies
    # (ml_pipeline/datasets/response_bodies_v1.csv) by the dedicated
    # trainer. Replaced the PyTorch LSTM step 2026-12-04 (torch runtime
    # memory); the LSTM trainer remains available offline for comparison.
    print("[+] Training response-body model (light, no torch)...")
    body_metrics = train_response_body_model(output_dir)

    manifest = {
        "schema": SCHEMA_VERSION,
        "feature_keys": FEATURE_KEYS,
        "dataset": str(data_path),
        "rows": len(df),
        "benign_rows": int((y == 0).sum()),
        "anomalous_rows": int((y == 1).sum()),
        "response_body_model": body_metrics,
        "artifacts": {
            "isolation_forest": "isolation_forest.pkl",
            "feature_scaler": "feature_scaler.pkl",
            "iforest_calibration": "iforest_calibration.json",
            "tabular_ranker": "tabular_ranker.pkl",
            "response_body_model": "response_body_model.pkl",
        },
    }
    (output_dir / "response_model_manifest.json").write_text(json.dumps(manifest, indent=2))
    print(f"[+] Training complete. Artifacts saved to {output_dir}")


def main():
    parser = argparse.ArgumentParser(description="Train response-differential ML models.")
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--output", type=Path, default=Path(MODELS_DIR))
    args = parser.parse_args()
    train_pipeline(args.data, args.output)


if __name__ == "__main__":
    main()
