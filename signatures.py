"""
Post-Quantum Digital Signature wrapper.

Wraps ML-DSA-65 (the NIST FIPS 204 standardized version of CRYSTALS-Dilithium)
via the `dilithium-py` reference implementation. Used to sign threat alerts
and autonomous-response audit events so their integrity/authenticity can be
verified even against a future quantum adversary.
"""

from __future__ import annotations

from dataclasses import dataclass
from dilithium_py.ml_dsa import ML_DSA_65


@dataclass
class SigKeyPair:
    public_key: bytes
    secret_key: bytes


class PQCSigner:
    algorithm_name = "ML-DSA-65"

    @staticmethod
    def generate_keypair() -> SigKeyPair:
        pk, sk = ML_DSA_65.keygen()
        return SigKeyPair(public_key=pk, secret_key=sk)

    @staticmethod
    def sign(secret_key: bytes, message: bytes) -> bytes:
        return ML_DSA_65.sign(secret_key, message)

    @staticmethod
    def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
        try:
            return ML_DSA_65.verify(public_key, message, signature)
        except Exception:
            return False
