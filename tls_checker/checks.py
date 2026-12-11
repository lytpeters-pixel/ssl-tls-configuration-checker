"""Review declared TLS configuration and a single verified loopback handshake."""

from datetime import datetime, timezone
from hashlib import sha256
import socket
import ssl

PROTOCOLS = ("SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
APPROVED_TLS12 = {
    "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384",
}


def review_configuration(document):
    required = {"minimum_version", "tls12_ciphers"}
    if (not isinstance(document, dict) or not required <= document.keys()
            or document.keys() - (required | {"maximum_version"})):
        raise ValueError("expected minimum_version, tls12_ciphers and optional maximum_version")
    minimum = document["minimum_version"]
    ciphers = document["tls12_ciphers"]
    if not isinstance(minimum, str) or minimum not in PROTOCOLS:
        raise ValueError("unrecognized minimum_version")
    maximum = document.get("maximum_version")
    if "maximum_version" in document and maximum not in PROTOCOLS:
        raise ValueError("unrecognized maximum_version")
    if maximum is not None and PROTOCOLS.index(maximum) < PROTOCOLS.index(minimum):
        raise ValueError("maximum_version precedes minimum_version")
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
    if maximum is not None:
        checks["protocol_ceiling"] = {
            "status": "pass" if maximum == "TLSv1.3" else "review",
            "declared": maximum,
            "recommendation": "Enable TLS 1.3 where the deployment and approved clients support it.",
        }
    if minimum == "TLSv1.3":
        checks["tls12_cipher_baseline"]["status"] = "not_applicable"
    return {"source": "declared_configuration", "checks": checks}


def renewal_check(not_after, now, min_days):
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), timezone.utc)
    remaining = (expires - now).days
    if expires <= now:
        status = "expired"
    elif remaining < min_days:
        status = "review"
    else:
        status = "pass"
    return {
        "expires_at_utc": expires.isoformat(),
        "whole_days_remaining": remaining,
        "warning_threshold_days": min_days,
        "status": status,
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
                "leaf_sha256": sha256(tls.getpeercert(binary_form=True)).hexdigest(),
                "negotiated_protocol": tls.version(),
                "negotiated_cipher": cipher,
                "cipher_secret_bits": bits,
                "certificate_renewal": renewal_check(cert["notAfter"], datetime.now(timezone.utc), min_days),
            }
