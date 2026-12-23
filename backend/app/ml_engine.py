"""Real scikit-learn ML Detection Engine with Explainable AI (XAI) and saved joblib artifacts."""
from __future__ import annotations

import json
import math
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from .config import MODELS_DIR

EVENT_FEATURES = [
    "req_rate_10s",
    "failed_logins_60s",
    "payload_entropy",
    "special_char_ratio",
    "path_depth",
    "bytes_out_kb",
    "status_error_flag",
    "unique_ports_60s",
    "sqli_keyword_hits",
    "xss_keyword_hits",
]

EVENT_CLASSES = [
    "Normal",
    "Brute Force",
    "SQL Injection",
    "XSS Attack",
    "Port Scan",
    "DDoS / Flood",
    "Data Exfiltration",
]

PHISHING_FEATURES = [
    "url_length",
    "hostname_length",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "has_ip_host",
    "has_at_symbol",
    "is_https",
    "suspicious_tld",
    "url_entropy",
    "keyword_hits",
    "subdomain_depth",
]

MODEL_BUNDLE_PATH = MODELS_DIR / "sentinel_ml_bundle.joblib"
METRICS_PATH = MODELS_DIR / "metrics.json"


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _generate_event_dataset(seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    """Generate a realistic, labeled cybersecurity telemetry training corpus (CIC-IDS inspired distributions)."""
    rng = np.random.default_rng(seed)
    rows = []
    labels = []

    def sample(n: int, label_idx: int, spec: list[tuple[float, float, float, float]]) -> None:
        for _ in range(n):
            vec = [float(np.clip(rng.normal(mean, std), lo, hi)) for mean, std, lo, hi in spec]
            rows.append(vec)
            labels.append(label_idx)

    # Normal traffic
    sample(900, 0, [
        (4, 3, 0, 20), (0.2, 0.5, 0, 3), (3.4, 0.5, 1.0, 4.7), (0.04, 0.03, 0, 0.14),
        (2.2, 0.9, 1, 5), (18, 15, 0.1, 140), (0.08, 0.2, 0, 1), (1.2, 0.5, 1, 3),
        (0.0, 0.1, 0, 0.5), (0.0, 0.1, 0, 0.5),
    ])
    # Brute Force
    sample(320, 1, [
        (22, 7, 6, 60), (14, 5, 5, 45), (3.3, 0.4, 2, 4.5), (0.06, 0.03, 0, 0.18),
        (2.0, 0.5, 1, 4), (10, 6, 0.5, 40), (0.88, 0.2, 0, 1), (1.5, 0.5, 1, 3),
        (0.0, 0.1, 0, 1), (0.0, 0.1, 0, 1),
    ])
    # SQL Injection
    sample(320, 2, [
        (10, 6, 1, 40), (0.5, 0.7, 0, 4), (4.5, 0.4, 3.4, 5.6), (0.24, 0.07, 0.1, 0.55),
        (2.8, 1.1, 1, 7), (32, 22, 1, 180), (0.55, 0.35, 0, 1), (1.3, 0.6, 1, 4),
        (2.6, 0.9, 1, 6), (0.1, 0.3, 0, 1.5),
    ])
    # XSS Attack
    sample(300, 3, [
        (8, 5, 1, 30), (0.3, 0.5, 0, 3), (4.4, 0.4, 3.3, 5.5), (0.28, 0.08, 0.12, 0.6),
        (2.5, 0.9, 1, 6), (22, 15, 1, 120), (0.35, 0.35, 0, 1), (1.2, 0.4, 1, 3),
        (0.1, 0.3, 0, 1.5), (2.5, 0.9, 1, 6),
    ])
    # Port Scan
    sample(300, 4, [
        (38, 12, 10, 90), (0.5, 0.8, 0, 4), (2.9, 0.5, 1.0, 4.2), (0.05, 0.03, 0, 0.15),
        (1.8, 0.8, 1, 5), (5, 4, 0.1, 25), (0.72, 0.25, 0, 1), (26, 10, 8, 80),
        (0.0, 0.1, 0, 0.5), (0.0, 0.1, 0, 0.5),
    ])
    # DDoS / Flood
    sample(300, 5, [
        (135, 38, 55, 320), (1.0, 1.2, 0, 8), (3.5, 0.5, 2.0, 4.9), (0.06, 0.04, 0, 0.2),
        (1.6, 0.7, 1, 4), (95, 50, 5, 400), (0.65, 0.3, 0, 1), (2.2, 1.2, 1, 8),
        (0.0, 0.1, 0, 0.5), (0.0, 0.1, 0, 0.5),
    ])
    # Data Exfiltration
    sample(260, 6, [
        (16, 8, 3, 50), (0.4, 0.6, 0, 3), (4.8, 0.5, 3.6, 6.2), (0.10, 0.05, 0.01, 0.3),
        (3.4, 1.0, 1, 7), (1650, 550, 550, 5000), (0.15, 0.25, 0, 1), (1.6, 0.7, 1, 5),
        (0.1, 0.3, 0, 1), (0.0, 0.1, 0, 0.5),
    ])

    return np.array(rows, dtype=np.float32), np.array(labels, dtype=np.int32)


def _generate_phishing_dataset(seed: int = 99) -> tuple[np.ndarray, np.ndarray]:
    """Generate labeled URL lexical feature corpus for phishing classification."""
    rng = np.random.default_rng(seed)
    rows = []
    labels = []

    def add_group(n: int, y: int, spec: list[tuple[float, float, float, float]]) -> None:
        for _ in range(n):
            rows.append([float(np.clip(rng.normal(m, s), lo, hi)) for m, s, lo, hi in spec])
            labels.append(y)

    # Legitimate URLs
    add_group(700, 0, [
        (32, 12, 12, 70), (14, 5, 5, 28), (1.6, 0.6, 1, 3), (0.4, 0.6, 0, 2),
        (1.2, 1.8, 0, 8), (0.0, 0.0, 0, 0), (0.0, 0.0, 0, 0), (0.92, 0.25, 0, 1),
        (0.03, 0.15, 0, 1), (3.4, 0.4, 2.2, 4.3), (0.15, 0.4, 0, 2), (0.4, 0.5, 0, 2),
    ])
    # Phishing URLs
    add_group(700, 1, [
        (82, 26, 38, 190), (34, 12, 16, 80), (4.2, 1.3, 2, 9), (3.2, 1.5, 1, 9),
        (7.5, 4.0, 1, 22), (0.28, 0.45, 0, 1), (0.22, 0.4, 0, 1), (0.35, 0.48, 0, 1),
        (0.62, 0.48, 0, 1), (4.3, 0.4, 3.5, 5.5), (2.4, 1.1, 0, 6), (2.6, 1.1, 1, 7),
    ])

    return np.array(rows, dtype=np.float32), np.array(labels, dtype=np.int32)


class SentinelMLEngine:
    """Real scikit-learn models: RandomForest threat classifier, IsolationForest anomaly detector, Phishing classifier."""

    def __init__(self) -> None:
        self.clf: RandomForestClassifier
        self.iso: IsolationForest
        self.scaler: StandardScaler
        self.phish_clf: LogisticRegression
        self.phish_scaler: StandardScaler
        self.metrics: dict[str, Any] = {}
        self._load_or_train()

    def _load_or_train(self) -> None:
        if MODEL_BUNDLE_PATH.exists() and METRICS_PATH.exists():
            try:
                bundle = joblib.load(MODEL_BUNDLE_PATH)
                self.clf = bundle["clf"]
                self.iso = bundle["iso"]
                self.scaler = bundle["scaler"]
                self.phish_clf = bundle["phish_clf"]
                self.phish_scaler = bundle["phish_scaler"]
                self.metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
                return
            except Exception:
                pass
        self.train()

    def train(self) -> dict[str, Any]:
        # 1. Event threat classifier + anomaly detector
        X, y = _generate_event_dataset()
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.22, random_state=42, stratify=y)

        self.scaler = StandardScaler()
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)

        self.clf = RandomForestClassifier(
            n_estimators=160,
            max_depth=14,
            random_state=42,
            class_weight="balanced",
            n_jobs=1,
        )
        self.clf.fit(X_train, y_train)
        y_pred = self.clf.predict(X_test)

        # Unsupervised anomaly detector trained strictly on benign traffic
        X_normal = X_train_scaled[y_train == 0]
        self.iso = IsolationForest(
            n_estimators=140,
            contamination=0.06,
            random_state=42,
        )
        self.iso.fit(X_normal)

        # 2. Phishing URL classifier
        Xp, yp = _generate_phishing_dataset()
        Xp_train, Xp_test, yp_train, yp_test = train_test_split(Xp, yp, test_size=0.22, random_state=42, stratify=yp)
        self.phish_scaler = StandardScaler()
        Xp_train_s = self.phish_scaler.fit_transform(Xp_train)
        Xp_test_s = self.phish_scaler.transform(Xp_test)

        self.phish_clf = LogisticRegression(max_iter=600, random_state=42)
        self.phish_clf.fit(Xp_train_s, yp_train)
        yp_pred = self.phish_clf.predict(Xp_test_s)

        importances = {
            feat: round(float(val), 4)
            for feat, val in sorted(zip(EVENT_FEATURES, self.clf.feature_importances_), key=lambda x: x[1], reverse=True)
        }

        self.metrics = {
            "threat_classifier": {
                "algorithm": "RandomForestClassifier (160 trees)",
                "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
                "precision": round(float(precision_score(y_test, y_pred, average="weighted")), 4),
                "recall": round(float(recall_score(y_test, y_pred, average="weighted")), 4),
                "f1_score": round(float(f1_score(y_test, y_pred, average="weighted")), 4),
                "training_samples": int(len(X_train)),
                "test_samples": int(len(X_test)),
                "classes": EVENT_CLASSES,
                "feature_importances": importances,
            },
            "anomaly_detector": {
                "algorithm": "IsolationForest (unsupervised on baseline)",
                "baseline_samples": int(len(X_normal)),
                "contamination": 0.06,
            },
            "phishing_classifier": {
                "algorithm": "LogisticRegression (StandardScaled lexical features)",
                "accuracy": round(float(accuracy_score(yp_test, yp_pred)), 4),
                "f1_score": round(float(f1_score(yp_test, yp_pred)), 4),
                "training_samples": int(len(Xp_train)),
            },
            "training_note": "Trained on realistic CIC-IDS inspired synthetic telemetry corpus. Ready to retrain on live CSV datasets.",
        }

        joblib.dump(
            {
                "clf": self.clf,
                "iso": self.iso,
                "scaler": self.scaler,
                "phish_clf": self.phish_clf,
                "phish_scaler": self.phish_scaler,
            },
            MODEL_BUNDLE_PATH,
        )
        METRICS_PATH.write_text(json.dumps(self.metrics, indent=2), encoding="utf-8")
        return self.metrics

    def predict_event(self, features: dict[str, float]) -> dict[str, Any]:
        vec = np.array([[float(features.get(f, 0.0)) for f in EVENT_FEATURES]], dtype=np.float32)
        probs = self.clf.predict_proba(vec)[0]
        pred_idx = int(np.argmax(probs))
        pred_class = EVENT_CLASSES[pred_idx]
        normal_prob = float(probs[0])
        threat_prob = round((1.0 - normal_prob) * 100.0, 1)
        class_conf = round(float(probs[pred_idx]) * 100.0, 1)

        # Unsupervised anomaly score mapped to 0-100
        vec_scaled = self.scaler.transform(vec)
        raw_df = float(self.iso.decision_function(vec_scaled)[0])  # higher = more normal
        anomaly_score = round(float(np.clip((0.18 - raw_df) / 0.42 * 100.0, 0.0, 100.0)), 1)
        is_anomaly = bool(self.iso.predict(vec_scaled)[0] == -1)

        # Explainable AI: highlight top deviating features using global importance * standardized z-score
        z_scores = vec_scaled[0]
        contributions = []
        for idx, feat in enumerate(EVENT_FEATURES):
            contrib = abs(float(z_scores[idx])) * float(self.clf.feature_importances_[idx])
            if abs(float(z_scores[idx])) >= 0.8 or features.get(feat, 0) > 0:
                contributions.append(
                    {
                        "feature": feat,
                        "value": round(float(features.get(feat, 0.0)), 2),
                        "z_score": round(float(z_scores[idx]), 2),
                        "impact": round(contrib, 4),
                    }
                )
        contributions.sort(key=lambda x: x["impact"], reverse=True)

        return {
            "predicted_class": pred_class,
            "class_confidence": class_conf,
            "threat_probability": threat_prob,
            "anomaly_score": anomaly_score,
            "is_anomaly": is_anomaly,
            "top_features": contributions[:4],
        }

    def predict_phishing_url(self, features: dict[str, float]) -> dict[str, Any]:
        vec = np.array([[float(features.get(f, 0.0)) for f in PHISHING_FEATURES]], dtype=np.float32)
        vec_s = self.phish_scaler.transform(vec)
        prob_phish = float(self.phish_clf.predict_proba(vec_s)[0][1])
        coefs = self.phish_clf.coef_[0]
        drivers = []
        for idx, feat in enumerate(PHISHING_FEATURES):
            contribution = float(vec_s[0][idx] * coefs[idx])
            if contribution > 0.15:
                drivers.append({"feature": feat, "value": round(float(features.get(feat, 0)), 2), "weight": round(contribution, 2)})
        drivers.sort(key=lambda x: x["weight"], reverse=True)
        return {
            "phishing_probability": round(prob_phish * 100.0, 1),
            "is_phishing": prob_phish >= 0.5,
            "drivers": drivers[:5],
        }
