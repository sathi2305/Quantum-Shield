"""
Synthetic network-flow generator.

Produces a mix of benign traffic flows and injected "attack" flows
(port scans, brute force, DDoS-like bursts, data exfiltration) with
statistically distinguishable characteristics, so the downstream
anomaly detector has a realistic-ish signal to learn from.

This does NOT touch any real network interface, and generates no
real packets — it is a pure data simulator for demo/training purposes.
"""

from __future__ import annotations

import random
import ipaddress
from dataclasses import dataclass, asdict
from typing import List


@dataclass
class NetworkFlow:
    flow_id: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    duration_ms: float
    packets: int
    bytes_total: int
    bytes_per_packet: float
    packets_per_sec: float
    unique_ports_touched: int
    syn_count: int
    failed_conn_ratio: float
    label: str  # "benign" or the attack type, used only for evaluation/demo display


class TrafficGenerator:
    def __init__(self, seed: int = 42):
        self.rng = random.Random(seed)

    def _random_ip(self, private: bool = True) -> str:
        if private:
            return f"10.0.{self.rng.randint(0, 255)}.{self.rng.randint(1, 254)}"
        return str(ipaddress.IPv4Address(self.rng.randint(2 ** 24, 2 ** 32 - 1)))

    def _benign_flow(self, flow_id: int) -> NetworkFlow:
        packets = self.rng.randint(10, 500)
        duration = self.rng.uniform(50, 5000)
        bytes_total = packets * self.rng.randint(200, 1400)
        return NetworkFlow(
            flow_id=flow_id,
            src_ip=self._random_ip(),
            dst_ip=self._random_ip(private=False),
            src_port=self.rng.randint(1024, 65535),
            dst_port=self.rng.choice([80, 443, 443, 443, 22, 53, 8080]),
            protocol=self.rng.choice(["TCP", "TCP", "UDP"]),
            duration_ms=duration,
            packets=packets,
            bytes_total=bytes_total,
            bytes_per_packet=bytes_total / packets,
            packets_per_sec=packets / max(duration / 1000, 0.01),
            unique_ports_touched=self.rng.randint(1, 2),
            syn_count=self.rng.randint(1, 3),
            failed_conn_ratio=self.rng.uniform(0.0, 0.05),
            label="benign",
        )

    def _port_scan_flow(self, flow_id: int) -> NetworkFlow:
        packets = self.rng.randint(200, 2000)
        duration = self.rng.uniform(200, 2000)
        return NetworkFlow(
            flow_id=flow_id,
            src_ip=self._random_ip(private=False),
            dst_ip=self._random_ip(),
            src_port=self.rng.randint(1024, 65535),
            dst_port=self.rng.randint(1, 65535),
            protocol="TCP",
            duration_ms=duration,
            packets=packets,
            bytes_total=packets * self.rng.randint(40, 80),
            bytes_per_packet=self.rng.uniform(40, 80),
            packets_per_sec=packets / max(duration / 1000, 0.01),
            unique_ports_touched=self.rng.randint(80, 500),
            syn_count=packets,
            failed_conn_ratio=self.rng.uniform(0.7, 0.99),
            label="port_scan",
        )

    def _brute_force_flow(self, flow_id: int) -> NetworkFlow:
        packets = self.rng.randint(100, 800)
        duration = self.rng.uniform(1000, 8000)
        return NetworkFlow(
            flow_id=flow_id,
            src_ip=self._random_ip(private=False),
            dst_ip=self._random_ip(),
            src_port=self.rng.randint(1024, 65535),
            dst_port=self.rng.choice([22, 3389, 21, 445]),
            protocol="TCP",
            duration_ms=duration,
            packets=packets,
            bytes_total=packets * self.rng.randint(60, 150),
            bytes_per_packet=self.rng.uniform(60, 150),
            packets_per_sec=packets / max(duration / 1000, 0.01),
            unique_ports_touched=1,
            syn_count=self.rng.randint(50, 300),
            failed_conn_ratio=self.rng.uniform(0.6, 0.95),
            label="brute_force",
        )

    def _ddos_flow(self, flow_id: int) -> NetworkFlow:
        packets = self.rng.randint(5000, 50000)
        duration = self.rng.uniform(100, 1000)
        return NetworkFlow(
            flow_id=flow_id,
            src_ip=self._random_ip(private=False),
            dst_ip=self._random_ip(),
            src_port=self.rng.randint(1024, 65535),
            dst_port=self.rng.choice([80, 443]),
            protocol=self.rng.choice(["TCP", "UDP"]),
            duration_ms=duration,
            packets=packets,
            bytes_total=packets * self.rng.randint(40, 60),
            bytes_per_packet=self.rng.uniform(40, 60),
            packets_per_sec=packets / max(duration / 1000, 0.01),
            unique_ports_touched=1,
            syn_count=packets,
            failed_conn_ratio=self.rng.uniform(0.3, 0.7),
            label="ddos",
        )

    def _exfiltration_flow(self, flow_id: int) -> NetworkFlow:
        packets = self.rng.randint(500, 3000)
        duration = self.rng.uniform(5000, 60000)
        bytes_total = packets * self.rng.randint(1200, 1500)
        return NetworkFlow(
            flow_id=flow_id,
            src_ip=self._random_ip(),
            dst_ip=self._random_ip(private=False),
            src_port=self.rng.randint(1024, 65535),
            dst_port=self.rng.choice([443, 8443, 21, 22]),
            protocol="TCP",
            duration_ms=duration,
            packets=packets,
            bytes_total=bytes_total,
            bytes_per_packet=bytes_total / packets,
            packets_per_sec=packets / max(duration / 1000, 0.01),
            unique_ports_touched=1,
            syn_count=self.rng.randint(1, 3),
            failed_conn_ratio=self.rng.uniform(0.0, 0.05),
            label="exfiltration",
        )

    def generate(self, num_flows: int = 300, attack_ratio: float = 0.10) -> List[NetworkFlow]:
        attack_builders = [
            self._port_scan_flow,
            self._brute_force_flow,
            self._ddos_flow,
            self._exfiltration_flow,
        ]
        n_attacks = max(1, int(num_flows * attack_ratio))
        n_benign = num_flows - n_attacks

        flows: List[NetworkFlow] = []
        flow_id = 0
        for _ in range(n_benign):
            flows.append(self._benign_flow(flow_id))
            flow_id += 1
        for _ in range(n_attacks):
            builder = self.rng.choice(attack_builders)
            flows.append(builder(flow_id))
            flow_id += 1

        self.rng.shuffle(flows)
        # re-issue sequential flow ids after shuffling for readability
        for i, f in enumerate(flows):
            f.flow_id = i
        return flows

    @staticmethod
    def to_dicts(flows: List[NetworkFlow]) -> List[dict]:
        return [asdict(f) for f in flows]
