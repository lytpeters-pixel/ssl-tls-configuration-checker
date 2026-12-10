# Local verification

AI-assisted run on December 9, 2026 with Python 3.9.6 and LibreSSL 2.8.3 on macOS. Peter Olaitan's independent reproduction is pending.

`python3 -m unittest discover -s tests -v` passed all 7 tests with loopback socket access. A prior sandboxed run passed 5 tests and skipped the 2 that needed a listener. The live checks accepted a trusted certificate with a localhost SAN and rejected a trusted certificate with a different SAN. The demonstration negotiated TLS 1.2 and ECDHE-RSA-CHACHA20-POLY1305 with 44 whole days remaining on the ephemeral certificate. This Python build reports no TLS 1.3 support, so TLS 1.3 negotiation remains unverified.

The legacy manifest produced 2 review items and the baseline manifest passed both declared rules. The live fixture's TLS settings are independent of those manifests. The negotiated ChaCha20 suite comes from the live runtime and is outside the project's intentionally narrow declared AES-GCM allowlist.
