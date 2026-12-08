"""Real post-quantum round trips, negative tests and key storage."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import phoenix_quantum as pq
from tools import phoenix_quantum as cli

try:
    from cryptography.exceptions import InvalidSignature, InvalidTag
    from cryptography.hazmat.primitives.asymmetric import x25519
    BACKEND = pq.status()["ok"]
except ImportError:
    BACKEND = False


@unittest.skipUnless(BACKEND, "Optional post-quantum runtime is unavailable")
class QuantumTests(unittest.TestCase):
    def setUp(self):
        self.signer, self.kem, self.x = pq.new_keys()
        self.data = b"sanitized Phoenix Guardian evidence"

    def test_round_trips(self):
        signature = pq.sign(self.data, self.signer)
        pq.verify(self.data, signature, self.signer.public_key())
        encrypted = pq.encrypt(self.data, self.kem.public_key(), self.x.public_key())
        self.assertEqual(pq.decrypt(encrypted, self.kem, self.x), self.data)
        self.assertNotIn(self.data, encrypted)

    def test_tampered_evidence_and_wrong_signer_rejected(self):
        sig = pq.sign(self.data, self.signer)
        other, _, _ = pq.new_keys()
        with self.assertRaises(InvalidSignature):
            pq.verify(self.data + b"x", sig, self.signer.public_key())
        with self.assertRaises(InvalidSignature):
            pq.verify(self.data, sig, other.public_key())

    def test_ciphertext_tampering_wrong_recipient_and_downgrade_rejected(self):
        enc = pq.encrypt(self.data, self.kem.public_key(), self.x.public_key())
        with self.assertRaises(InvalidTag):
            pq.decrypt(enc[:-1] + bytes([enc[-1] ^ 1]), self.kem, self.x)
        with self.assertRaises(InvalidTag):
            pq.decrypt(enc, self.kem, x25519.X25519PrivateKey.generate())
        with self.assertRaises(ValueError):
            pq.decrypt(b"x" + enc[1:], self.kem, self.x)
        with self.assertRaises(ValueError):
            pq.decrypt(enc[:20], self.kem, self.x)

    def test_wrong_key_type_and_oversized_input(self):
        with self.assertRaises(ValueError):
            pq.sign(self.data, self.x)
        with self.assertRaises(ValueError):
            pq.encrypt(self.data, self.x.public_key(), self.x.public_key())
        with self.assertRaises(ValueError):
            pq.sign(b"x" * (pq.MAX_EVIDENCE + 1), self.signer)

    def test_persistent_encrypted_keyset(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "keys"
            password = b"unique example passphrase"
            cli.create_keyset(target, password)
            for name in cli.KEY_NAMES:
                self.assertTrue((target / (name + ".private.pem")).read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
            with self.assertRaises(ValueError):
                cli.load_key(target, "mlkem768", b"wrong password")
            with self.assertRaises(FileExistsError):
                cli.create_keyset(target, password)
            ciphertext = pq.encrypt(self.data, cli.load_key(target, "mlkem768"), cli.load_key(target, "x25519"))
            self.assertEqual(pq.decrypt(ciphertext, cli.load_key(target, "mlkem768", password),
                                        cli.load_key(target, "x25519", password)), self.data)
            signature = pq.sign(self.data, cli.load_key(target, "mldsa65", password))
            pq.verify(self.data, signature, cli.load_key(target, "mldsa65"))

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "report"
            cli.write_new(target, b"original")
            with self.assertRaises(FileExistsError):
                cli.write_new(target, b"replacement")
            self.assertEqual(target.read_bytes(), b"original")

    def test_status_is_real(self):
        self.assertTrue(pq.self_test()["tamper_rejection"])


class MissingBackendTests(unittest.TestCase):
    def test_no_classical_fallback(self):
        with mock.patch("phoenix_quantum._backend", side_effect=pq.QuantumUnavailable("unavailable")):
            self.assertFalse(pq.status()["ok"])
            with self.assertRaises(pq.QuantumUnavailable):
                pq.new_keys()


if __name__ == "__main__":
    unittest.main()
