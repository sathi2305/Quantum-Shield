"""
AI-driven threat detector.

Uses an unsupervised Isolation Forest to score how anomalous each
network flow is relative to the overall traffic distribution, without
needing labeled attack data ahead of time (fitting the "autonomous /
zero-day-aware" framing of the project). A calibrated score is mapped
to a severity band for the downstream autonomous defense orchestrator.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


@dataclass
class ThreatAlert:
    flow_id: int
    anomaly_score: float      # higher = more anomalous (post-transform, >=0 roughly)
    is_anomaly: bool
    severity: str
    src_ip: str
    dst_ip: str
    dst_port: int
    true_label: str           # ground-truth label from the simulator, for demo evaluation


class AnomalyDetector:
    def __init__(self, contamination: float = 0.10, n_estimators: int = 200, random_state: int = 42):
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            n_estimators=n_estimators,
            contamination=contamination,
            random_state=random_state,
        )
        self._fitted = False

    def fit(self, X: np.ndarray) -> "AnomalyDetector":
        X_scaled = self.scaler.fit_transform(X)
        self.model.fit(X_scaled)
        self._fitted = True
        return self

    def score(self, X: np.ndarray) -> np.ndarray:
        """Returns a non-negative anomaly score; higher = more anomalous."""
        if not self._fitted:
            raise RuntimeError("AnomalyDetector must be fit() before scoring.")
        X_scaled = self.scaler.transform(X)
        # decision_function: higher = more normal. Flip and shift so higher = more anomalous.
        raw = self.model.decision_function(X_scaled)
        return -raw

    @staticmethod
    def _severity_from_score(score: float, bands: dict) -> str:
        # bands like {"low": 0.0, "medium": 0.15, "high": 0.30, "critical": 0.50}
        severity = "none"
        for band, threshold in sorted(bands.items(), key=lambda kv: kv[1]):
            if score >= threshold:
                severity = band
        return severity

    def analyze(self, df, X: np.ndarray, severity_bands: dict) -> List[ThreatAlert]:
        scores = self.score(X)
        preds = self.model.predict(self.scaler.transform(X))  # -1 anomaly, 1 normal

        alerts = []
        for i, row in df.reset_index(drop=True).iterrows():
            is_anom = bool(preds[i] == -1)
            sev = self._severity_from_score(float(scores[i]), severity_bands) if is_anom else "none"
            alerts.append(
                ThreatAlert(
                    flow_id=int(row["flow_id"]),
                    anomaly_score=float(scores[i]),
                    is_anomaly=is_anom,
                    severity=sev,
                    src_ip=row["src_ip"],
                    dst_ip=row["dst_ip"],
                    dst_port=int(row["dst_port"]),
                    true_label=row["label"],
                )
            )
        return alerts
