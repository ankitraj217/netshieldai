import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

ARTIFACT_ROOT = Path("server/ml/artifacts/cicids2018_v1")


def train_from_parquet(data_path: str, sample_rows: int = 200_000) -> dict:
    ARTIFACT_ROOT.mkdir(parents=True, exist_ok=True)

    df = pd.read_parquet(data_path) if data_path.endswith(".parquet") else pd.read_csv(data_path)
    if len(df) > sample_rows:
        df = df.sample(n=sample_rows, random_state=42)

    label_col = "Label" if "Label" in df.columns else "label"
    drop_cols = [c for c in ["Flow ID", "Src IP", "Dst IP", "Timestamp", label_col] if c in df.columns]

    y_raw = df[label_col].astype(str).str.strip()
    X = df.drop(columns=drop_cols).select_dtypes(include=[np.number]).copy()
    X = X.replace([np.inf, -np.inf], np.nan)
    medians = X.median().fillna(0.0)
    X = X.fillna(medians)

    le = LabelEncoder()
    y = le.fit_transform(y_raw)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s = scaler.transform(X_test)

    clf = XGBClassifier(
        n_estimators=200,
        max_depth=7,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric="mlogloss",
        tree_method="hist",
        random_state=42,
    )
    clf.fit(X_train_s, y_train)

    preds = clf.predict(X_test_s)
    iso = IsolationForest(n_estimators=100, contamination="auto", random_state=42, n_jobs=-1)
    benign_mask = le.inverse_transform(y_train) == "Benign"
    if benign_mask.any():
        iso.fit(X_train_s[benign_mask])

    metrics = {
        "dataset": "CSE-CIC-IDS2018",
        "rows_used": int(len(X)),
        "classes": le.classes_.tolist(),
        "accuracy": round(float(accuracy_score(y_test, preds) * 100), 2),
        "precision": round(float(precision_score(y_test, preds, average="weighted", zero_division=0) * 100), 2),
        "recall": round(float(recall_score(y_test, preds, average="weighted", zero_division=0) * 100), 2),
        "f1_score": round(float(f1_score(y_test, preds, average="weighted", zero_division=0) * 100), 2),
    }

    joblib.dump(clf, ARTIFACT_ROOT / "xgb_model.joblib")
    joblib.dump(iso, ARTIFACT_ROOT / "iso_forest.joblib")
    joblib.dump(scaler, ARTIFACT_ROOT / "scaler.joblib")
    joblib.dump(le, ARTIFACT_ROOT / "label_encoder.joblib")
    (ARTIFACT_ROOT / "feature_columns.json").write_text(json.dumps(list(X.columns), indent=2))
    (ARTIFACT_ROOT / "medians.json").write_text(json.dumps(medians.to_dict(), indent=2))
    (ARTIFACT_ROOT / "metrics.json").write_text(json.dumps(metrics, indent=2))
    return metrics