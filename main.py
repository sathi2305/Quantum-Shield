#!/usr/bin/env python3
"""
Next-Gen Quantum Shield — CLI demo runner.

    python main.py --demo
    python main.py --pqc-demo
    python main.py --demo --flows 500 --attack-ratio 0.08
"""

from __future__ import annotations

import argparse
import json
import sys

import yaml
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from src.threat_intel.data_generator import TrafficGenerator
from src.threat_intel.feature_extractor import flows_to_dataframe, extract_feature_matrix
from src.threat_intel.anomaly_detector import AnomalyDetector
from src.defense.orchestrator import AutonomousOrchestrator
from src.pqc.kem import PQCKeyExchange
from src.pqc.signatures import PQCSigner
from src.pqc.hybrid_crypto import encrypt_for_recipient, decrypt_from_sender
from src.utils.logger import AuditLogger

console = Console()


def load_config(path: str = "config.yaml") -> dict:
    with open(path) as f:
        return yaml.safe_load(f)


def run_pqc_demo(cfg: dict):
    console.print(Panel.fit(
        f"[bold cyan]Hybrid PQC Secure Channel Demo[/bold cyan]\n"
        f"KEM: {PQCKeyExchange.algorithm_name}   Signature: {PQCSigner.algorithm_name}",
    ))

    # SOC backend generates its long-term PQC keypairs
    soc_kem_keys = PQCKeyExchange.generate_keypair()
    soc_sig_keys = PQCSigner.generate_keypair()
    console.print(f"[green]✓[/green] SOC backend generated ML-KEM-768 keypair "
                  f"(pub {len(soc_kem_keys.encapsulation_key)}B / "
                  f"priv {len(soc_kem_keys.decapsulation_key)}B)")

    # Sensor node generates its own signing keypair (to authenticate itself)
    sensor_sig_keys = PQCSigner.generate_keypair()
    console.print(f"[green]✓[/green] Sensor node generated ML-DSA-65 signing keypair "
                  f"(pub {len(sensor_sig_keys.public_key)}B / "
                  f"priv {len(sensor_sig_keys.secret_key)}B)")

    message = json.dumps({
        "alert": "critical",
        "src_ip": "203.0.113.77",
        "detail": "Suspected DDoS burst detected by AI threat engine",
    }).encode()
    console.print(f"\n[bold]Plaintext alert:[/bold] {message.decode()}")

    envelope = encrypt_for_recipient(
        plaintext=message,
        recipient_kem_public_key=soc_kem_keys.encapsulation_key,
        sender_sig_secret_key=sensor_sig_keys.secret_key,
        sender_sig_public_key=sensor_sig_keys.public_key,
    )
    console.print(f"[green]✓[/green] Sensor encrypted+signed message "
                  f"({len(envelope.ciphertext)} b64 chars ciphertext)")

    recovered = decrypt_from_sender(envelope, soc_kem_keys.decapsulation_key)
    console.print(f"[green]✓[/green] SOC backend decapsulated shared secret, "
                  f"verified ML-DSA-65 signature, and decrypted AES-256-GCM payload")
    console.print(f"\n[bold]Recovered plaintext:[/bold] {recovered.decode()}")
    console.print(f"[bold]Match:[/bold] {'[green]YES[/green]' if recovered == message else '[red]NO[/red]'}")

    console.print("\n[dim]Tamper check: flipping one bit of ciphertext...[/dim]")
    import base64
    tampered = envelope
    raw = bytearray(base64.b64decode(tampered.ciphertext))
    raw[0] ^= 0xFF
    tampered.ciphertext = base64.b64encode(bytes(raw)).decode()
    try:
        decrypt_from_sender(tampered, soc_kem_keys.decapsulation_key)
        console.print("[red]✗ tamper was not detected (unexpected)[/red]")
    except Exception as e:
        console.print(f"[green]✓[/green] Tampering correctly detected and rejected: {e}")


def run_full_demo(cfg: dict, flows_override: int | None, attack_ratio_override: float | None):
    traffic_cfg = cfg["traffic"]
    detector_cfg = cfg["detector"]
    orch_cfg = cfg["orchestrator"]
    log_cfg = cfg["logging"]

    num_flows = flows_override or traffic_cfg["num_flows"]
    attack_ratio = attack_ratio_override if attack_ratio_override is not None else traffic_cfg["attack_ratio"]

    console.print(Panel.fit(
        "[bold cyan]Next-Gen Quantum Shield[/bold cyan]\n"
        "Autonomous Threat Intelligence and Cyber Defense via Hybrid AI & PQC",
    ))

    # 1. Generate synthetic traffic
    console.rule("[bold]1. Simulated Network Telemetry[/bold]")
    gen = TrafficGenerator(seed=traffic_cfg["random_seed"])
    flows = gen.generate(num_flows=num_flows, attack_ratio=attack_ratio)
    df = flows_to_dataframe(flows)
    console.print(f"Generated {len(df)} flows "
                  f"({(df['label'] == 'benign').sum()} benign, "
                  f"{(df['label'] != 'benign').sum()} malicious)")
    console.print(df["label"].value_counts().to_string())

    # 2. AI anomaly detection
    console.rule("[bold]2. AI Threat Detection (Isolation Forest)[/bold]")
    X = extract_feature_matrix(df)
    detector = AnomalyDetector(
        contamination=detector_cfg["contamination"],
        n_estimators=detector_cfg["n_estimators"],
        random_state=detector_cfg["random_state"],
    )
    detector.fit(X)
    alerts = detector.analyze(df, X, orch_cfg["severity_bands"])
    flagged = [a for a in alerts if a.is_anomaly]

    tp = sum(1 for a in flagged if a.true_label != "benign")
    fp = sum(1 for a in flagged if a.true_label == "benign")
    fn = sum(1 for a in alerts if not a.is_anomaly and a.true_label != "benign")
    console.print(f"Flagged {len(flagged)} / {len(alerts)} flows as anomalous.")
    console.print(f"  true positives (real attacks caught): {tp}")
    console.print(f"  false positives (benign flagged):     {fp}")
    console.print(f"  false negatives (attacks missed):     {fn}")

    table = Table(title="Top flagged flows")
    for col in ["flow_id", "src_ip", "dst_port", "severity", "anomaly_score", "true_label"]:
        table.add_column(col)
    for a in sorted(flagged, key=lambda x: -x.anomaly_score)[:10]:
        table.add_row(str(a.flow_id), a.src_ip, str(a.dst_port), a.severity,
                      f"{a.anomaly_score:.3f}", a.true_label)
    console.print(table)

    # 3. Autonomous response
    console.rule("[bold]3. Autonomous Defense Orchestrator[/bold]")
    orchestrator = AutonomousOrchestrator(orch_cfg["actions"])
    responses = orchestrator.respond_batch(alerts)
    resp_table = Table(title="Autonomous responses")
    for col in ["flow_id", "src_ip", "severity", "action", "detail"]:
        resp_table.add_column(col, overflow="fold")
    for r in responses[:10]:
        resp_table.add_row(str(r.flow_id), r.src_ip, r.severity,
                            r.action_taken["action"], r.action_taken["detail"])
    console.print(resp_table)
    if len(responses) > 10:
        console.print(f"...and {len(responses) - 10} more responses (see audit log).")

    # 4. Secure transmission of the audit trail via hybrid PQC
    console.rule("[bold]4. Securing the Audit Trail with Hybrid PQC[/bold]")
    soc_kem_keys = PQCKeyExchange.generate_keypair()
    node_sig_keys = PQCSigner.generate_keypair()

    audit_logger = AuditLogger(log_cfg["audit_log_path"], sig_secret_key=node_sig_keys.secret_key)
    for r in responses:
        audit_logger.log_event({
            "flow_id": r.flow_id, "src_ip": r.src_ip, "dst_ip": r.dst_ip,
            "severity": r.severity, "anomaly_score": r.anomaly_score,
            "true_label": r.true_label, "action": r.action_taken,
        })
    console.print(f"[green]✓[/green] Wrote {len(responses)} signed audit events to "
                  f"{log_cfg['audit_log_path']} (ML-DSA-65 signed)")

    summary_payload = json.dumps({
        "total_flows": len(alerts), "flagged": len(flagged),
        "responses": [r.action_taken["action"] for r in responses],
    }).encode()
    envelope = encrypt_for_recipient(
        plaintext=summary_payload,
        recipient_kem_public_key=soc_kem_keys.encapsulation_key,
        sender_sig_secret_key=node_sig_keys.secret_key,
        sender_sig_public_key=node_sig_keys.public_key,
    )
    recovered = decrypt_from_sender(envelope, soc_kem_keys.decapsulation_key)
    assert recovered == summary_payload
    console.print(f"[green]✓[/green] Session summary encrypted with hybrid "
                  f"{PQCKeyExchange.algorithm_name}+AES-256-GCM, signed with "
                  f"{PQCSigner.algorithm_name}, transmitted to SOC, and verified.")

    console.rule("[bold]Done[/bold]")
    console.print("Run [bold]python main.py --pqc-demo[/bold] to see the PQC crypto layer in isolation.")


def main():
    parser = argparse.ArgumentParser(description="Next-Gen Quantum Shield demo runner")
    parser.add_argument("--demo", action="store_true", help="Run the full AI + defense + PQC pipeline demo")
    parser.add_argument("--pqc-demo", action="store_true", help="Run only the hybrid PQC crypto demo")
    parser.add_argument("--flows", type=int, default=None, help="Override number of simulated flows")
    parser.add_argument("--attack-ratio", type=float, default=None, help="Override fraction of attack flows")
    parser.add_argument("--config", type=str, default="config.yaml")
    args = parser.parse_args()

    cfg = load_config(args.config)

    if args.pqc_demo:
        run_pqc_demo(cfg)
        return
    if args.demo:
        run_full_demo(cfg, args.flows, args.attack_ratio)
        return

    parser.print_help()
    sys.exit(0)


if __name__ == "__main__":
    main()
