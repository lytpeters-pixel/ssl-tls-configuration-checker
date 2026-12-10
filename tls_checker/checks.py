"""Review declared TLS configuration and a single verified loopback handshake."""

from datetime import datetime, timezone
import socket
import ssl

PROTOCOLS = {"SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}
APPROVED_TLS12 = {
    "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384",
}


def review_configuration(document):
    if not isinstance(document, dict) or set(document) != {"minimum_version", "tls12_ciphers"}:
        raise ValueError("expected minimum_version and tls12_ciphers")
    minimum = document["minimum_version"]
    ciphers = document["tls12_ciphers"]
    if not isinstance(minimum, str) or minimum not in PROTOCOLS:
        raise ValueError("unrecognized minimum_version")
    if not isinstance(ciphers, list) or any(not isinstance(name, str) or not name for name in ciphers):
        raise ValueError("tls12_ciphers must be a list of nonempty strings")
    outside = sorted(set(ciphers) - APPROVED_TLS12)
    checks = {
        "protocol_floor": {
            "status": "pass" if minimum in {"TLSv1.2", "TLSv1.3"} else "review",
            "declared": minimum,
            "recommendation": "Set TLS 1.2 or later and validate approved client compatibility.",
        },
        "tls12_cipher_baseline": {
            "status": "pass" if ciphers and not outside else "review",
            "outside_baseline": outside,
            "recommendation": "Compare enabled TLS 1.2 suites to the approved deployment policy.",
        },
    }
    if minimum == "TLSv1.3":
        checks["tls12_cipher_baseline"]["status"] = "not_applicable"
    return {"source": "declared_configuration", "checks": checks}


def renewal_check(not_after, now, min_days):
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), timezone.utc)
    remaining = (expires - now).days
    return {
        "expires_at_utc": expires.isoformat(),
        "whole_days_remaining": remaining,
        "warning_threshold_days": min_days,
        "status": "review" if remaining < min_days else "pass",
    }


def observe_loopback(port, ca_file, min_days=30):
    if not 1 <= port <= 65_535 or min_days < 0:
        raise ValueError("use a valid port and nonnegative renewal window")
    context = ssl.create_default_context(cafile=str(ca_file))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection(("127.0.0.1", port), timeout=3) as connection:
        with context.wrap_socket(connection, server_hostname="localhost") as tls:
            cert = tls.getpeercert()
            cipher, _, bits = tls.cipher()
            return {
                "source": "verified_loopback_handshake",
                "tls_library": ssl.OPENSSL_VERSION,
                "identity": "localhost",
                "verified": True,
                "negotiated_protocol": tls.version(),
                "negotiated_cipher": cipher,
                "cipher_secret_bits": bits,
                "certificate_renewal": renewal_check(cert["notAfter"], datetime.now(timezone.utc), min_days),
            }
