"""
Hybrid PQC encryption envelope.

Post-quantum KEMs like ML-KEM are used to agree on a symmetric key, not to
encrypt bulk data directly. This module implements the standard "hybrid"
pattern used in real PQC deployments (e.g. TLS 1.3 with ML-KEM):

    1. Sender encapsulates a fresh shared secret against the recipient's
       ML-KEM public key  -> (shared_secret, kem_ciphertext)
    2. shared_secret is fed through HKDF-like derivation (SHA-256) to get
       a 256-bit AES key
    3. The actual message is encrypted with AES-256-GCM using that key
    4. The sender signs the whole envelope with ML-DSA-65 so the recipient
       can verify integrity + authenticity
    5. Recipient decapsulates the KEM ciphertext with their private key to
       re-derive the same AES key, verifies the signature, then decrypts

This gives confidentiality (AES-GCM), quantum-resistant key agreement
(ML-KEM-768), and quantum-resistant authenticity (ML-DSA-65).
"""

from __future__ import annotations

import hashlib
import json
import base64
from dataclasses import dataclass, asdict

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from .kem import PQCKeyExchange
from .signatures import PQCSigner


def _derive_aes_key(shared_secret: bytes) -> bytes:
    """Derive a 256-bit AES key from the KEM shared secret via SHA-256."""
    return hashlib.sha256(shared_secret).digest()


@dataclass
class SecureEnvelope:
    kem_ciphertext: str      # base64
    nonce: str                # base64
    ciphertext: str           # base64
    tag: str                  # base64
    signature: str            # base64
    signer_public_key: str    # base64 (so the verifier doesn't need it out of band)
    kem_algorithm: str
    sig_algorithm: str

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @staticmethod
    def from_json(data: str) -> "SecureEnvelope":
        return SecureEnvelope(**json.loads(data))


def encrypt_for_recipient(
    plaintext: bytes,
    recipient_kem_public_key: bytes,
    sender_sig_secret_key: bytes,
    sender_sig_public_key: bytes,
) -> SecureEnvelope:
    """Sender-side: encrypt + sign a message for a given recipient."""
    shared_secret, kem_ciphertext = PQCKeyExchange.encapsulate(recipient_kem_public_key)
    aes_key = _derive_aes_key(shared_secret)

    nonce = get_random_bytes(12)
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    # Sign over the KEM ciphertext + AES ciphertext + nonce so the whole
    # envelope is tamper-evident, not just the plaintext.
    to_sign = kem_ciphertext + nonce + ciphertext + tag
    signature = PQCSigner.sign(sender_sig_secret_key, to_sign)

    return SecureEnvelope(
        kem_ciphertext=base64.b64encode(kem_ciphertext).decode(),
        nonce=base64.b64encode(nonce).decode(),
        ciphertext=base64.b64encode(ciphertext).decode(),
        tag=base64.b64encode(tag).decode(),
        signature=base64.b64encode(signature).decode(),
        signer_public_key=base64.b64encode(sender_sig_public_key).decode(),
        kem_algorithm=PQCKeyExchange.algorithm_name,
        sig_algorithm=PQCSigner.algorithm_name,
    )


def decrypt_from_sender(
    envelope: SecureEnvelope,
    recipient_kem_secret_key: bytes,
) -> bytes:
    """Recipient-side: verify signature, then decapsulate + decrypt."""
    kem_ciphertext = base64.b64decode(envelope.kem_ciphertext)
    nonce = base64.b64decode(envelope.nonce)
    ciphertext = base64.b64decode(envelope.ciphertext)
    tag = base64.b64decode(envelope.tag)
    signature = base64.b64decode(envelope.signature)
    signer_public_key = base64.b64decode(envelope.signer_public_key)

    to_verify = kem_ciphertext + nonce + ciphertext + tag
    if not PQCSigner.verify(signer_public_key, to_verify, signature):
        raise ValueError("Signature verification failed — envelope may be tampered with.")

    shared_secret = PQCKeyExchange.decapsulate(recipient_kem_secret_key, kem_ciphertext)
    aes_key = _derive_aes_key(shared_secret)

    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext
