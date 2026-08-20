# Next-Gen Quantum Shield
### Autonomous Threat Intelligence and Cyber Defense via Hybrid AI & PQC

A working prototype/demo project that combines:

1. **AI Threat Intelligence** — an unsupervised ML pipeline (Isolation Forest) that
   profiles simulated network flow telemetry and flags anomalous / malicious behavior.
2. **Post-Quantum Cryptography (PQC)** — NIST-standardized **ML-KEM-768** (Kyber) for
   quantum-resistant key exchange and **ML-DSA-65** (Dilithium) for quantum-resistant
   digital signatures, combined into a **hybrid encryption scheme** (PQC KEM + AES-256-GCM)
   for securing threat-intel messages in transit.
3. **Autonomous Defense Orchestrator** — a rule/severity-driven response engine that takes
   ML alerts and automatically simulates containment actions (block IP, isolate host,
   throttle, alert SOC), with a full audit trail signed using PQC signatures.

> **Scope note:** This is an educational / academic prototype (suitable for a course
> project, thesis demo, or portfolio piece). It simulates network telemetry and defensive
> actions in software rather than integrating with real firewalls/EDR/SIEM products, and
> it does not contain any exploit or offensive code. The cryptography uses real,
> standards-based PQC primitives (via the `kyber-py` / `dilithium-py` reference
> implementations of ML-KEM / ML-DSA) so the crypto logic itself is genuine — but these
> pure-Python libraries are for learning/prototyping, not hardened for production use.
> For production, use a vetted library such as liboqs / Open Quantum Safe.

---

## Architecture

```
                         ┌─────────────────────────┐
   Simulated Network --->│   Feature Extractor      │
   Traffic (flows)       │  (src/threat_intel)      │
                         └────────────┬─────────────┘
                                      │ feature vectors
                                      v
                         ┌─────────────────────────┐
                         │  Anomaly Detector (AI)    │
                         │  Isolation Forest model   │
                         └────────────┬─────────────┘
                                      │ scored alerts
                                      v
                         ┌─────────────────────────┐
                         │  Autonomous Orchestrator  │
                         │  (src/defense)            │
                         │  severity -> response     │
                         └────────────┬─────────────┘
                                      │ signed audit event
                                      v
                         ┌─────────────────────────┐
                         │  Hybrid PQC Crypto Layer  │
                         │  ML-KEM-768 + AES-256-GCM │
                         │  ML-DSA-65 signatures      │
                         │  (src/pqc)                │
                         └─────────────────────────┘
                     Secure, quantum-resistant transmission
                     of alerts/audit logs to a SOC endpoint
```

## Project layout

```
quantum_shield/
├── README.md
├── requirements.txt
├── config.yaml
├── main.py                        # CLI entry point / demo runner
├── src/
│   ├── threat_intel/
│   │   ├── data_generator.py      # synthetic network flow generator (benign + attack)
│   │   ├── feature_extractor.py   # turns raw flows into numeric feature vectors
│   │   └── anomaly_detector.py    # Isolation Forest based AI detector
│   ├── pqc/
│   │   ├── kem.py                 # ML-KEM-768 (Kyber) key exchange wrapper
│   │   ├── signatures.py          # ML-DSA-65 (Dilithium) signature wrapper
│   │   └── hybrid_crypto.py       # Hybrid PQC-KEM + AES-256-GCM envelope encryption
│   ├── defense/
│   │   ├── actions.py             # simulated containment actions
│   │   └── orchestrator.py        # severity -> autonomous response engine
│   └── utils/
│       └── logger.py              # structured JSON logging + signed audit trail
└── tests/
    ├── test_pqc.py
    └── test_anomaly_detector.py
```

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Running the demo

```bash
# Full end-to-end pipeline: generate traffic -> detect threats -> respond -> secure-transmit
python main.py --demo

# Just show the PQC hybrid encryption handshake
python main.py --pqc-demo

# Adjust how much synthetic traffic / how many injected attacks
python main.py --demo --flows 500 --attack-ratio 0.08
```

Example output includes:
- A summary of generated flows (benign vs. attack)
- ML anomaly scores and which flows were flagged
- The orchestrator's autonomous response per flagged flow (block/isolate/throttle/alert)
- A demonstration of the ML-KEM-768 key exchange, ML-DSA-65 signing/verification, and the
  resulting encrypted+signed audit payload
- A JSON audit log written to `logs/audit_log.jsonl`

## Running tests

```bash
pip install pytest
pytest tests/ -v
```

## Extending this project

- Swap `data_generator.py` for a real packet-capture / NetFlow ingestion module (e.g. via
  `scapy` or `pyshark`) to run against live or recorded traffic.
- Replace Isolation Forest with a supervised model (e.g. gradient-boosted trees or a small
  neural net) once labeled data is available, or add it as a second "hybrid AI" stage.
- Swap the pure-Python PQC reference implementations for `liboqs-python` in production
  for optimized, side-channel-hardened primitives.
- Wire `src/defense/actions.py` into real infrastructure (firewall APIs, EDR APIs, SOAR
  playbooks) instead of simulated actions.

## Disclaimer

This project is provided for educational and research purposes (e.g., coursework,
academic demonstration, portfolio use). It does not perform any real network blocking,
does not scan or attack real systems, and should not be presented as a production-grade
security product without significant further hardening, testing, and review.
