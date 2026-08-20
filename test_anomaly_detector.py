import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.threat_intel.data_generator import TrafficGenerator
from src.threat_intel.feature_extractor import flows_to_dataframe, extract_feature_matrix
from src.threat_intel.anomaly_detector import AnomalyDetector


def test_generator_produces_requested_flow_count():
    gen = TrafficGenerator(seed=1)
    flows = gen.generate(num_flows=100, attack_ratio=0.1)
    assert len(flows) == 100
    assert sum(1 for f in flows if f.label != "benign") >= 9


def test_detector_flags_more_attacks_than_benign_proportionally():
    gen = TrafficGenerator(seed=1)
    flows = gen.generate(num_flows=300, attack_ratio=0.15)
    df = flows_to_dataframe(flows)
    X = extract_feature_matrix(df)

    detector = AnomalyDetector(contamination=0.15, n_estimators=100, random_state=1)
    detector.fit(X)
    bands = {"low": 0.0, "medium": 0.15, "high": 0.30, "critical": 0.50}
    alerts = detector.analyze(df, X, bands)

    flagged_attacks = sum(1 for a in alerts if a.is_anomaly and a.true_label != "benign")
    total_attacks = sum(1 for a in alerts if a.true_label != "benign")
    # the unsupervised model should catch a solid majority of injected attacks
    assert flagged_attacks / total_attacks > 0.5
