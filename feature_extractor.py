"""
Converts raw NetworkFlow records into a numeric feature matrix suitable
for the anomaly detection model.
"""

from __future__ import annotations

from typing import List
import numpy as np
import pandas as pd

from .data_generator import NetworkFlow

FEATURE_COLUMNS = [
    "duration_ms",
    "packets",
    "bytes_total",
    "bytes_per_packet",
    "packets_per_sec",
    "unique_ports_touched",
    "syn_count",
    "failed_conn_ratio",
]


def flows_to_dataframe(flows: List[NetworkFlow]) -> pd.DataFrame:
    records = [
        {
            "flow_id": f.flow_id,
            "src_ip": f.src_ip,
            "dst_ip": f.dst_ip,
            "dst_port": f.dst_port,
            "protocol": f.protocol,
            "label": f.label,
            **{col: getattr(f, col) for col in FEATURE_COLUMNS},
        }
        for f in flows
    ]
    return pd.DataFrame.from_records(records)


def extract_feature_matrix(df: pd.DataFrame) -> np.ndarray:
    """
    Log-scale skewed count/byte features and return a plain numpy matrix.
    Log1p keeps the model robust to the huge dynamic range between benign
    and volumetric attack traffic (e.g. DDoS packet counts).
    """
    X = df[FEATURE_COLUMNS].copy()
    for col in ["packets", "bytes_total", "packets_per_sec", "syn_count", "unique_ports_touched"]:
        X[col] = np.log1p(X[col])
    return X.values.astype(float)
