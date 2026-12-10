"""Perform one verified localhost TLS handshake with disposable trust material."""

from contextlib import contextmanager
import json
from pathlib import Path
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
import threading

from tls_checker.checks import observe_loopback


@contextmanager
def local_certificate(common_name="localhost"):
    with TemporaryDirectory() as directory:
        cert = Path(directory) / "lab.pem"
        key = Path(directory) / "lab.key"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "45", "-keyout", str(key), "-out", str(cert),
            "-subj", f"/CN={common_name}", "-addext", f"subjectAltName=DNS:{common_name}",
        ], check=True, capture_output=True, timeout=20)
        yield cert, key


@contextmanager
def one_connection(cert, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(cert), str(key))
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(4)
        failures = []

        def accept():
            try:
                connection, _ = server.accept()
                with connection:
                    connection.settimeout(3)
                    with context.wrap_socket(connection, server_side=True):
                        pass
            except OSError as exc:
                failures.append(exc)

        thread = threading.Thread(target=accept)
        thread.start()
        try:
            yield server.getsockname()[1], failures
        finally:
            thread.join()


def main():
    with local_certificate() as (cert, key):
        with one_connection(cert, key) as (port, failures):
            result = observe_loopback(port, cert)
        if failures:
            raise RuntimeError("fixture handshake failed") from failures[0]
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
