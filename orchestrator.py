"""
Autonomous Defense Orchestrator.

Consumes ThreatAlert objects from the AI detector and maps their
severity to an automated containment action, per the policy defined
in config.yaml. Every decision + resulting action is recorded as a
structured, signable audit event so the whole autonomous response
chain is explainable and auditable (important for real SOC/compliance
use, and demonstrated here via the PQC signature layer).
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import List, Dict

from ..threat_intel.anomaly_detector import ThreatAlert
from .actions import ACTION_REGISTRY, ActionResult


@dataclass
class ResponseRecord:
    flow_id: int
    src_ip: str
    dst_ip: str
    dst_port: int
    severity: str
    anomaly_score: float
    true_label: str
    action_taken: dict


class AutonomousOrchestrator:
    def __init__(self, severity_action_map: Dict[str, str]):
        """
        severity_action_map: e.g. {"low": "alert_soc", "medium": "throttle_source",
                                    "high": "block_ip", "critical": "isolate_host"}
        """
        self.severity_action_map = severity_action_map

    def respond(self, alert: ThreatAlert) -> ResponseRecord | None:
        if not alert.is_anomaly or alert.severity == "none":
            return None

        action_name = self.severity_action_map.get(alert.severity, "alert_soc")
        action_fn = ACTION_REGISTRY[action_name]
        result: ActionResult = action_fn(alert.src_ip)

        return ResponseRecord(
            flow_id=alert.flow_id,
            src_ip=alert.src_ip,
            dst_ip=alert.dst_ip,
            dst_port=alert.dst_port,
            severity=alert.severity,
            anomaly_score=round(alert.anomaly_score, 4),
            true_label=alert.true_label,
            action_taken=asdict(result),
        )

    def respond_batch(self, alerts: List[ThreatAlert]) -> List[ResponseRecord]:
        records = []
        for alert in alerts:
            record = self.respond(alert)
            if record is not None:
                records.append(record)
        return records
