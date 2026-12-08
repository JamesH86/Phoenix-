"""Owner-operated, offline post-quantum evidence protection."""
from __future__ import annotations

import argparse
import getpass
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import phoenix_quantum as pq

KEY_NAMES = ("mldsa65", "mlkem768", "x25519")
MAX_FILE = pq.MAX_EVIDENCE + 4096


def read_file(path, limit=MAX_FILE):
    with Path(path).open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Input exceeds the supported size.")
    return data


def write_new(path, contents, mode=0o600):
    """Never overwrite an existing file, including a symbolic link."""
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def create_keyset(directory, password):
    if len(password) < 14:
        raise ValueError("Use a unique passphrase of at least 14 characters.")
    _, s, *_ = pq._backend()
    directory = Path(directory).expanduser().resolve()
    if directory == ROOT or ROOT in directory.parents:
        raise ValueError("Store private keys outside the source repository.")
    keys = pq.new_keys()
    directory.mkdir(mode=0o700)
    created = []
    try:
        for name, key in zip(KEY_NAMES, keys):
            private = directory / (name + ".private.pem")
            public = directory / (name + ".public.pem")
            write_new(private, key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8,
                                                  s.BestAvailableEncryption(password)))
            created.append(private)
            write_new(public, key.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo))
            created.append(public)
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        directory.rmdir()
        raise


def load_key(directory, name, password=None):
    _, serialization, *_ = pq._backend()
    private = password is not None
    path = Path(directory).expanduser() / (name + (".private.pem" if private else ".public.pem"))
    raw = read_file(path, 32768)
    if private:
        if not raw.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
            raise ValueError("An encrypted PKCS#8 private key is required.")
        return serialization.load_pem_private_key(raw, password)
    return serialization.load_pem_public_key(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("self-test", help="run genuine post-quantum operations with synthetic data")
    keys = sub.add_parser("keygen", help="create a new private key directory (never overwrite)")
    keys.add_argument("keydir", type=Path)
    for action in ("sign", "verify", "encrypt", "decrypt"):
        cmd = sub.add_parser(action)
        cmd.add_argument("keydir", type=Path, help="trusted key directory")
        cmd.add_argument("input", type=Path)
        cmd.add_argument("output" if action != "verify" else "signature", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "self-test":
            result = pq.status()
            print(json.dumps(result, indent=2))
            return 0 if result["ok"] else 1
        if args.command == "keygen":
            password = getpass.getpass("New key passphrase: ")
            if password != getpass.getpass("Confirm key passphrase: "):
                raise ValueError("Passphrases do not match.")
            create_keyset(args.keydir, password.encode("utf-8"))
            print("Created encrypted private keys and public keys; back them up securely.")
            return 0
        data = read_file(args.input)
        password = None
        if args.command in ("sign", "decrypt"):
            password = getpass.getpass("Key passphrase: ").encode("utf-8")
        if args.command == "sign":
            output = pq.sign(data, load_key(args.keydir, "mldsa65", password))
        elif args.command == "verify":
            pq.verify(data, read_file(args.signature, 3309), load_key(args.keydir, "mldsa65"))
            print("ML-DSA-65 evidence signature verified against the supplied trusted key.")
            return 0
        elif args.command == "encrypt":
            output = pq.encrypt(data, load_key(args.keydir, "mlkem768"), load_key(args.keydir, "x25519"))
        else:
            output = pq.decrypt(data, load_key(args.keydir, "mlkem768", password),
                                load_key(args.keydir, "x25519", password))
        write_new(args.output, output)
        print("Completed; output written without overwriting an existing file.")
        return 0
    except Exception:
        print("Operation failed: check the trusted keyset, passphrase, input and output paths, and quantum runtime. No classical fallback.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
