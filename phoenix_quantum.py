"""Local post-quantum evidence protection; no network or key export service.

Uses pyca/cryptography's native ML-DSA and hybrid HPKE implementations.
The envelope is versioned and has exactly one accepted cryptographic suite.
"""
from __future__ import annotations

import hmac

MAGIC = b"PhoenixGuardian-HPKE-v1\x00"
SIGN_CONTEXT = b"PhoenixGuardian-Evidence-MLDSA65-v1\x00"
MAX_EVIDENCE = 16 * 1024 * 1024


class QuantumUnavailable(RuntimeError):
    """The required cryptographic implementation is unavailable."""


def _backend():
    try:
        from cryptography.hazmat.primitives import hpke, serialization
        from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
    except ImportError as exc:
        raise QuantumUnavailable("Install requirements-quantum.txt on a supported runtime.") from exc
    return hpke, serialization, mldsa, mlkem, x25519


def _suite():
    hpke, *_ = _backend()
    return hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256,
                      hpke.AEAD.AES_256_GCM)


def new_keys():
    _, _, mldsa, mlkem, x25519 = _backend()
    return (mldsa.MLDSA65PrivateKey.generate(), mlkem.MLKEM768PrivateKey.generate(),
            x25519.X25519PrivateKey.generate())


def _bounded(data):
    if not isinstance(data, bytes) or len(data) > MAX_EVIDENCE:
        raise ValueError("Evidence must be bytes, at most 16 MiB.")
    return data


def sign(data, private_key):
    _, _, mldsa, _, _ = _backend()
    if not isinstance(private_key, mldsa.MLDSA65PrivateKey):
        raise ValueError("An ML-DSA-65 private key is required.")
    return private_key.sign(SIGN_CONTEXT + _bounded(data))


def verify(data, signature, public_key):
    """Return normally only if signature is valid under the trusted key."""
    _, _, mldsa, _, _ = _backend()
    if not isinstance(public_key, mldsa.MLDSA65PublicKey):
        raise ValueError("A trusted ML-DSA-65 public key is required.")
    if len(signature) != 3309:
        raise ValueError("Invalid ML-DSA-65 signature size.")
    public_key.verify(signature, SIGN_CONTEXT + _bounded(data))


def encrypt(data, mlkem_key, x25519_key):
    hpke, _, _, mlkem, x25519 = _backend()
    if not isinstance(mlkem_key, mlkem.MLKEM768PublicKey) or not isinstance(x25519_key, x25519.X25519PublicKey):
        raise ValueError("Both trusted ML-KEM-768 and X25519 public keys are required.")
    recipient = hpke.MLKEM768X25519PublicKey(mlkem_key, x25519_key)
    return MAGIC + _suite().encrypt(_bounded(data), recipient, info=MAGIC)


def decrypt(envelope, mlkem_key, x25519_key):
    hpke, _, _, mlkem, x25519 = _backend()
    if not isinstance(mlkem_key, mlkem.MLKEM768PrivateKey) or not isinstance(x25519_key, x25519.X25519PrivateKey):
        raise ValueError("Both ML-KEM-768 and X25519 private keys are required.")
    overhead = len(MAGIC) + hpke.KEM.MLKEM768_X25519.enc_length() + 16
    if not isinstance(envelope, bytes) or not overhead <= len(envelope) <= MAX_EVIDENCE + overhead or not envelope.startswith(MAGIC):
        raise ValueError("Invalid or unsupported post-quantum evidence envelope.")
    recipient = hpke.MLKEM768X25519PrivateKey(mlkem_key, x25519_key)
    return _bounded(_suite().decrypt(envelope[len(MAGIC):], recipient, info=MAGIC))


def self_test():
    """Exercise the real algorithms using ephemeral keys and synthetic data."""
    from cryptography.exceptions import InvalidSignature, InvalidTag
    sig_key, kem_key, x_key = new_keys()
    sample = b"Phoenix Guardian synthetic evidence"
    signature = sign(sample, sig_key)
    verify(sample, signature, sig_key.public_key())
    ciphertext = encrypt(sample, kem_key.public_key(), x_key.public_key())
    if not hmac.compare_digest(decrypt(ciphertext, kem_key, x_key), sample):
        raise RuntimeError("Post-quantum decryption did not match input.")
    try:
        verify(sample + b"!", signature, sig_key.public_key())
    except InvalidSignature:
        pass
    else:
        raise RuntimeError("Modified evidence was incorrectly accepted.")
    try:
        decrypt(ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]), kem_key, x_key)
    except InvalidTag:
        pass
    else:
        raise RuntimeError("Modified ciphertext was incorrectly accepted.")
    return {"ok": True, "signature": "ML-DSA-65", "encryption": "Hybrid ML-KEM-768 + X25519 HPKE / AES-256-GCM",
            "tamper_rejection": True, "scope": "Ephemeral local evidence test; not a TLS or deployment attestation"}


def status():
    """Report actual runtime capability, not a simulated security score."""
    try:
        _backend()
        return self_test()
    except Exception:
        return {"ok": False, "scope": "Post-quantum evidence protection unavailable or self-test failed. No classical fallback."}
