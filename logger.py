"""
Structured JSON audit logging, optionally signed with a PQC signature
so the audit trail's integrity can be independently verified later
(e.g. by a compliance/forensics process holding the public key).
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Optional

from ..pqc.signatures import PQCSigner


class AuditLogger:
    def __init__(self, path: str, sig_secret_key: Optional[bytes] = None):
        self.path = path
        os.makedirs(os.path.dirname(path), exist_ok=True) if os.path.dirname(path) else None
        self.sig_secret_key = sig_secret_key

    def log_event(self, event: dict) -> dict:
        event = dict(event)
        event["ts"] = datetime.now(timezone.utc).isoformat()

        record = {"event": event}
        if self.sig_secret_key is not None:
            payload = json.dumps(event, sort_keys=True).encode()
            signature = PQCSigner.sign(self.sig_secret_key, payload)
            record["signature_b64"] = signature.hex()
            record["sig_algorithm"] = PQCSigner.algorithm_name

        with open(self.path, "a") as f:
            f.write(json.dumps(record) + "\n")
        return record
