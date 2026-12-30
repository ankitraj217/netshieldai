import re
from datetime import datetime
from pathlib import Path
from typing import Any
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.neighbors import LocalOutlierFactor
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

ARTIFACT_ROOT = Path(__file__).resolve().parents[2] / "ml" / "artifacts"
RESTRICTED_PORTS = {22, 23, 25, 445, 1433, 3306, 3389, 5432, 6379}
PROTO_MAP = {"TCP": 1.0, "UDP": 2.0, "ICMP": 3.0}


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_") or "model"


def _flow_to_features(port: int, packet_length: int, protocol: str, flag: str | None) -> list[float]:
    proto_val = PROTO_MAP.get((protocol or "TCP").upper(), 0.0)
    flag_u = (flag or "").upper()
    is_syn = 1.0 if "SYN" in flag_u else 0.0
    is_rst = 1.0 if "RST" in flag_u else 0.0
    is_priv = 1.0 if port in RESTRICTED_PORTS else 0.0
    log_len = float(np.log1p(max(packet_length, 0)))
    return [float(port), float(packet_length), log_len, proto_val, is_syn, is_rst, is_priv]


def _derive_label(source_ip: str, port: int, packet_length: int, flag: str | None, status: str | None) -> str:
    st = (status or "").upper()
    if "DANGER" in st or "ATTACK" in st or "MAL" in st:
        return "ATTACK"
    flag_u = (flag or "").upper()
    is_priv = port in RESTRICTED_PORTS
    is_external = not (source_ip or "").startswith(("192.168.", "10.", "172.16.", "127."))
    if is_priv and is_external:
        return "ATTACK"
    if "SYN" in flag_u and packet_length < 180 and is_priv:
        return "ATTACK"
    return "BENIGN"


class LightweightAIEngine:
    def __init__(self) -> None:
        ARTIFACT_ROOT.mkdir(parents=True, exist_ok=True)
        self.cache: dict[str, dict[str, Any]] = {}
        self.reload_all()

    def list_artifacts(self) -> list[str]:
        if not ARTIFACT_ROOT.exists():
            return []
        return sorted(p.name for p in ARTIFACT_ROOT.iterdir() if p.is_dir() and (p / "bundle.joblib").exists())

    def reload_all(self) -> list[str]:
        self.cache.clear()
        for name in self.list_artifacts():
            bundle_path = ARTIFACT_ROOT / name / "bundle.joblib"
            try:
                self.cache[name] = joblib.load(bundle_path)
            except Exception:
                continue
        return sorted(self.cache.keys())

    def train_on_flows(
        self,
        flows: list[Any],
        model_name: str,
        model_type: str,
        dataset_name: str,
    ) -> dict[str, Any]:
        slug = _slug(model_name)
        out_dir = ARTIFACT_ROOT / slug
        out_dir.mkdir(parents=True, exist_ok=True)

        X_rows: list[list[float]] = []
        y_rows: list[int] = []

        for f in flows:
            port = int(getattr(f, "destination_port", 0) or 0)
            plen = int(getattr(f, "packet_length", 0) or 0)
            proto = str(getattr(f, "protocol", "TCP") or "TCP")
            flag = getattr(f, "flag", None)
            src = str(getattr(f, "source_ip", "") or "")
            status = getattr(f, "status", None)
            X_rows.append(_flow_to_features(port, plen, proto, flag))
            y_rows.append(1 if _derive_label(src, port, plen, flag, status) == "ATTACK" else 0)

        source_tag = "DB_FLOWS"
        # Ensure at least 24 rows & both classes for a real split on fresh DBs
        if len(X_rows) < 24 or len(set(y_rows)) < 2:
            source_tag = "DB_PLUS_BOOTSTRAP"
            rng = np.random.default_rng(42)
            for _ in range(40):
                benign_x = [
                    float(rng.choice([80, 443, 8080, 53])),
                    float(rng.integers(200, 1450)),
                    float(np.log1p(rng.integers(200, 1450))),
                    1.0,
                    0.0,
                    0.0,
                    0.0,
                ]
                atk_x = [
                    float(rng.choice([22, 23, 445, 3389])),
                    float(rng.integers(40, 220)),
                    float(np.log1p(rng.integers(40, 220))),
                    1.0,
                    1.0,
                    float(rng.choice([0.0, 1.0])),
                    1.0,
                ]
                X_rows.extend([benign_x, atk_x])
                y_rows.extend([0, 1])

        X = np.array(X_rows, dtype=np.float32)
        y = np.array(y_rows, dtype=np.int32)

        stratify_y = y if np.bincount(y).min() >= 2 else None
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.25, random_state=int(datetime.utcnow().timestamp()) % 997, stratify=stratify_y
        )

        name_l = model_name.lower()
        is_unsupervised = "isolation" in name_l or "lof" in name_l or "factor" in name_l or model_type.lower() == "unsupervised"

        if "isolation" in name_l:
            est = IsolationForest(n_estimators=80, contamination=0.25, random_state=42)
            est.fit(X_train)
            y_pred = np.where(est.predict(X_test) == -1, 1, 0)
            kind = "anomaly"
        elif "lof" in name_l or "factor" in name_l:
            est = LocalOutlierFactor(n_neighbors=min(12, max(2, len(X_train) - 1)), novelty=True)
            scaler = StandardScaler().fit(X_train)
            est.fit(scaler.transform(X_train))
            y_pred = np.where(est.predict(scaler.transform(X_test)) == -1, 1, 0)
            bundle_scaler = scaler
            kind = "lof"
        elif "logistic" in name_l or "linear" in name_l:
            est = Pipeline([("scaler", StandardScaler()), ("clf", LogisticRegression(max_iter=300))])
            est.fit(X_train, y_train)
            y_pred = est.predict(X_test)
            kind = "classifier"
        else:
            est = RandomForestClassifier(n_estimators=80, max_depth=8, random_state=42)
            est.fit(X_train, y_train)
            y_pred = est.predict(X_test)
            kind = "classifier"

        acc = round(float(accuracy_score(y_test, y_pred) * 100), 1)
        prec = round(float(precision_score(y_test, y_pred, zero_division=0) * 100), 1)
        rec = round(float(recall_score(y_test, y_pred, zero_division=0) * 100), 1)
        f1 = round(float(f1_score(y_test, y_pred, zero_division=0) * 100), 1)
        tn_mask = y_test == 0
        fpr = round(float((y_pred[tn_mask] == 1).mean() * 100), 1) if tn_mask.any() else 0.0

        version = f"{slug}-{datetime.utcnow().strftime('%H%M%S')}"
        bundle = {
            "estimator": est,
            "scaler": bundle_scaler if kind == "lof" else None,
            "kind": kind,
            "model_name": model_name,
            "version": version,
            "trained_at": datetime.utcnow().isoformat(),
        }
        bundle_path = out_dir / "bundle.joblib"
        joblib.dump(bundle, bundle_path)
        self.cache[slug] = bundle

        return {
            "sample_count": int(len(X)),
            "accuracy": acc,
            "precision_score": prec,
            "recall_score": rec,
            "f1_score": f1,
            "false_positive_rate": fpr,
            "metrics_source": source_tag,
            "model_version": version,
            "artifact_path": str(bundle_path),
            "unsupervised": is_unsupervised,
        }

    def predict_flow(
        self,
        model_name: str,
        source_ip: str,
        port: int,
        packet_length: int,
        protocol: str,
        flag: str | None,
    ) -> dict[str, Any]:
        slug = _slug(model_name)
        bundle = self.cache.get(slug)
        if not bundle and self.cache:
            slug, bundle = next(iter(self.cache.items()))

        vec = np.array([_flow_to_features(port, packet_length, protocol, flag)], dtype=np.float32)

        if bundle:
            est = bundle["estimator"]
            kind = bundle["kind"]
            if kind == "classifier":
                probs = est.predict_proba(vec)[0]
                pred_idx = int(np.argmax(probs))
                conf = round(float(probs[pred_idx]) * 100, 1)
                is_attack = pred_idx == 1
            elif kind == "lof":
                scaled = bundle["scaler"].transform(vec)
                is_attack = int(est.predict(scaled)[0]) == -1
                conf = 84.0 if is_attack else 88.0
            else:
                is_attack = int(est.predict(vec)[0]) == -1
                conf = 82.0 if is_attack else 89.0

            risk = int(min(96, max(65, conf))) if is_attack else int(max(10, 100 - conf))
            severity = "Critical" if risk >= 85 else "High" if risk >= 70 else "Medium" if risk >= 45 else "Low"
            predicted_class = ("BRUTE_FORCE" if port in RESTRICTED_PORTS else "ANOMALOUS_FLOW") if is_attack else "BENIGN"
            behavior = "Lateral Probe" if (is_attack and port in RESTRICTED_PORTS) else ("Volumetric Burst" if is_attack else "Normal")
            return {
                "predicted_class": predicted_class,
                "behavior_label": behavior,
                "confidence_score": conf,
                "risk_score": risk,
                "severity": severity,
                "rationale": f"Fitted {bundle['model_name']} ({kind}) evaluated flow port={port}, len={packet_length}, flag={flag or 'NONE'}.",
                "inference_source": "SKLEARN_MODEL",
                "model_version": bundle["version"],
            }

        # Honest untrain-yet response (no fake ML claim)
        is_priv = port in RESTRICTED_PORTS
        return {
            "predicted_class": "PORT_SCAN" if is_priv else "BENIGN",
            "behavior_label": "Reconnaissance" if is_priv else "Normal",
            "confidence_score": 60.0,
            "risk_score": 55 if is_priv else 15,
            "severity": "Medium" if is_priv else "Low",
            "rationale": "No trained artifact cached yet; run Train Model first to use fitted sklearn weights.",
            "inference_source": "UNFITTED_BASELINE",
            "model_version": "unfitted-v0",
        }


ai_engine = LightweightAIEngine()