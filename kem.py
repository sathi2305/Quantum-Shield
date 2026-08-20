"""
Post-Quantum Key Encapsulation Mechanism wrapper.

Wraps ML-KEM-768 (the NIST FIPS 203 standardized version of CRYSTALS-Kyber)
via the `kyber-py` reference implementation. This is used to establish a
shared symmetric secret between two parties (e.g. a sensor node and the
SOC/analysis backend) that remains secure even against an attacker with
a large-scale quantum computer.
"""

from __future__ import annotations

from dataclasses import dataclass
from kyber_py.ml_kem import ML_KEM_768


@dataclass
class KemKeyPair:
    encapsulation_key: bytes   # public key
    decapsulation_key: bytes   # private key


class PQCKeyExchange:
    """Thin wrapper around ML-KEM-768 encapsulation/decapsulation."""

    algorithm_name = "ML-KEM-768"

    @staticmethod
    def generate_keypair() -> KemKeyPair:
        ek, dk = ML_KEM_768.keygen()
        return KemKeyPair(encapsulation_key=ek, decapsulation_key=dk)

    @staticmethod
    def encapsulate(encapsulation_key: bytes) -> tuple[bytes, bytes]:
        """
        Sender side. Given the recipient's public encapsulation key, produces
        a shared secret and the ciphertext to send to the recipient.
        Returns (shared_secret, ciphertext).
        """
        shared_secret, ciphertext = ML_KEM_768.encaps(encapsulation_key)
        return shared_secret, ciphertext

    @staticmethod
    def decapsulate(decapsulation_key: bytes, ciphertext: bytes) -> bytes:
        """
        Recipient side. Recovers the same shared secret from the ciphertext
        using the private decapsulation key.
        """
        return ML_KEM_768.decaps(decapsulation_key, ciphertext)
