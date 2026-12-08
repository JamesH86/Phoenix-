# Quantum Shield: post-quantum evidence protection

Phoenix Guardian can encrypt sensitive local evidence for a pinned recipient with hybrid HPKE (ML-KEM-768 + X25519, HKDF-SHA256, AES-256-GCM) and sign evidence with ML-DSA-65 (NIST FIPS 204). ML-KEM is defined by FIPS 203. The implementation uses pyca/cryptography rather than custom cryptographic primitives.

The optional module is separate from existing authentication and billing. It fails closed on unsupported runtimes, incorrect keys, corrupt ciphertext, and unknown envelope formats. No operational control keys, existing reports, TLS settings or cloud infrastructure are automatically changed.

## Install and verify

From the repository root, in the environment that runs Phoenix:

```sh
python -m pip install -r requirements-quantum.txt
python tools/phoenix_quantum.py self-test
python -m unittest tests.test_phoenix_quantum -v
python tools/quantum_tls_check.py
```

The last command requires OpenSSL 3.5+ and tests hybrid-only TLS 1.3 on loopback with a temporary, verified classical ECDSA certificate. It rejects a classical-only client and does not change real TLS settings.

In the authenticated dashboard, **Reports & Evidence → Quantum Shield Self-Test** runs genuine cryptographic operations on ephemeral synthetic data. It does not generate persistent keys or access your reports.

## Protect a local report

Choose a new private directory outside the repository. On Linux/macOS, for example:

```sh
python tools/phoenix_quantum.py keygen "$HOME/PhoenixQuantumKeys"
python tools/phoenix_quantum.py sign "$HOME/PhoenixQuantumKeys" report.md report.sig
python tools/phoenix_quantum.py verify "$HOME/PhoenixQuantumKeys" report.md report.sig
python tools/phoenix_quantum.py encrypt "$HOME/PhoenixQuantumKeys" report.md report.pq
python tools/phoenix_quantum.py decrypt "$HOME/PhoenixQuantumKeys" report.pq recovered.md
```

Replace paths on Windows. These commands prompt for a unique passphrase when private keys are needed. Back up the encrypted PKCS#8 private keys and passphrase separately using an approved recovery process. Use a private OS account and restrictive directory ACLs on Windows. Never commit private keys or passphrases. Encryption does not remove the original plaintext; manage plaintext copies under your evidence retention policy.

Distribute only public keys to an approved recipient or verifier via an authenticated channel. Validate the expected public-key identity independently and protect the local public-key directory from replacement. HPKE base mode protects confidentiality and integrity, not sender identity. Verify a separate ML-DSA signature against an independently trusted signer key before attributing evidence to a sender. Key rotation requires a new keyset; retain older keys securely for historical decryption and verification. Outputs are new files only, limited to evidence up to 16 MiB.

## Remaining migration boundary

- Local loopback control API and existing remote Tailscale access are unchanged. Do not expose the API to the public internet.
- HTTPS must be migrated at the TLS termination component, using provider-supported TLS 1.3 hybrid key establishment (e.g. X25519MLKEM768). Verify negotiated groups from supported clients, and account for compatibility and certificate authentication separately. Do not substitute HPKE file encryption for TLS.
- Existing license signatures and third-party integrations are unchanged; migration requires compatible verifiers and providers.
- No claim of FIPS 140 validation, production-wide quantum resistance, hardware-protected keys or retroactive encryption is made. This module is a reviewed-change candidate, not a substitute for an independent security audit.

References: https://cryptography.io/en/stable/hazmat/primitives/hpke/ ; https://cryptography.io/en/stable/hazmat/primitives/asymmetric/mldsa/ ; https://csrc.nist.gov/pubs/fips/203/final ; https://csrc.nist.gov/pubs/fips/204/final ; https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/
