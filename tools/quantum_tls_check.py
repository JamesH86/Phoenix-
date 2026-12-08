"""Verify hybrid-only TLS 1.3 on loopback with an ephemeral certificate.

This is a compatibility check, not an inspection of any production endpoint.
"""
from __future__ import annotations

import pathlib
import shutil
import socket
import subprocess
import tempfile
import time


def main():
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("OpenSSL 3.5+ is required")
    with tempfile.TemporaryDirectory() as tmp:
        cert, key = pathlib.Path(tmp) / "cert.pem", pathlib.Path(tmp) / "key.pem"
        subprocess.run([openssl, "req", "-x509", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", str(key), "-out", str(cert)],
                       check=True, capture_output=True, timeout=10)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        address = f"127.0.0.1:{port}"
        server = subprocess.Popen([openssl, "s_server", "-accept", address, "-cert", str(cert),
                                   "-key", str(key), "-tls1_3", "-groups", "X25519MLKEM768", "-www"],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 5
            while True:
                if server.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("Local TLS test server not available")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            def connect(group):
                return subprocess.run([openssl, "s_client", "-connect", address,
                                       "-servername", "localhost", "-tls1_3", "-groups", group,
                                       "-verify_return_error", "-verify_hostname", "localhost",
                                       "-CAfile", str(cert), "-brief", "-no_ign_eof"],
                                      input=b"", capture_output=True, timeout=5)
            hybrid = connect("X25519MLKEM768")
            if hybrid.returncode or b"Negotiated TLS1.3 group: X25519MLKEM768" not in hybrid.stderr or b"Verification: OK" not in hybrid.stderr:
                raise RuntimeError("Hybrid TLS negotiation or certificate verification failed")
            classical = connect("X25519")
            if classical.returncode == 0 or b"handshake failure" not in classical.stderr:
                raise RuntimeError("Classical-only handshake was not explicitly rejected")
            print("PASS: verified TLS 1.3 X25519MLKEM768; classical-only connection rejected.")
            print("Test certificate uses classical ECDSA. Production TLS remains unchanged.")
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


if __name__ == "__main__":
    main()
