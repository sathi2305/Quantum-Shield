import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.pqc.kem import PQCKeyExchange
from src.pqc.signatures import PQCSigner
from src.pqc.hybrid_crypto import encrypt_for_recipient, decrypt_from_sender


def test_kem_roundtrip():
    keys = PQCKeyExchange.generate_keypair()
    secret, ct = PQCKeyExchange.encapsulate(keys.encapsulation_key)
    recovered = PQCKeyExchange.decapsulate(keys.decapsulation_key, ct)
    assert secret == recovered


def test_signature_roundtrip():
    keys = PQCSigner.generate_keypair()
    msg = b"threat-intel audit event"
    sig = PQCSigner.sign(keys.secret_key, msg)
    assert PQCSigner.verify(keys.public_key, msg, sig) is True


def test_signature_rejects_tampered_message():
    keys = PQCSigner.generate_keypair()
    sig = PQCSigner.sign(keys.secret_key, b"original")
    assert PQCSigner.verify(keys.public_key, b"tampered", sig) is False


def test_hybrid_encrypt_decrypt_roundtrip():
    recipient_keys = PQCKeyExchange.generate_keypair()
    sender_keys = PQCSigner.generate_keypair()
    plaintext = b"critical: block 203.0.113.77"

    envelope = encrypt_for_recipient(
        plaintext, recipient_keys.encapsulation_key,
        sender_keys.secret_key, sender_keys.public_key,
    )
    recovered = decrypt_from_sender(envelope, recipient_keys.decapsulation_key)
    assert recovered == plaintext


def test_hybrid_detects_tampering():
    import base64
    recipient_keys = PQCKeyExchange.generate_keypair()
    sender_keys = PQCSigner.generate_keypair()

    envelope = encrypt_for_recipient(
        b"hello soc", recipient_keys.encapsulation_key,
        sender_keys.secret_key, sender_keys.public_key,
    )
    raw = bytearray(base64.b64decode(envelope.ciphertext))
    raw[0] ^= 0xFF
    envelope.ciphertext = base64.b64encode(bytes(raw)).decode()

    try:
        decrypt_from_sender(envelope, recipient_keys.decapsulation_key)
        assert False, "tampering should have been detected"
    except ValueError:
        pass
