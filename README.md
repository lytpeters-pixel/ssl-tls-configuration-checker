# SSL/TLS Security Configuration Checker

Review a declared TLS configuration against a narrow baseline, or connect once to an authorized loopback lab endpoint and record the verified peer identity, negotiated protocol, cipher and certificate lifetime.

## Install and run

Use Python 3.9 or newer. Run directly from the repository root with the standard library. The self-contained live lab also requires an `openssl` executable that supports `req -addext`, plus permission to bind a loopback socket.

```sh
python3 -m tls_checker config lab/legacy.json
python3 -m tls_checker config lab/baseline.json
python3 -m lab.demo
python3 -m unittest discover -s tests -v
```

To assess another authorized local service, pass its port and an explicit trust file. The connection is pinned to `127.0.0.1` and verifies the name `localhost`.

```sh
python3 -m tls_checker loopback --port 8443 --ca-file /path/to/lab-ca.pem --min-days 30
```

The command exits 0 on successful evaluation and 2 on invalid input or connection failure. Review statuses are in the JSON. The controlled lab creates a temporary key and certificate, verifies one handshake and removes both files on exit.

## Methodology and remediation

- **Declared configuration** takes an explicit protocol floor and expanded OpenSSL TLS 1.2 cipher names. The small baseline recognizes four ECDHE AES-GCM suites. Any other name is a review item. Compare reviewed suites with authoritative deployment requirements, including compatible clients and acceptable alternatives.
- **Handshake observation** enforces Python's chain and name verification with the supplied trust material, offers TLS 1.2 or higher where supported, and records the negotiated result. A certificate near renewal is flagged using whole days and a configurable threshold.

See `tls_checker/checks.py` for the configuration/observation boundary and `lab/demo.py` for disposable trust material and the one-connection fixture. For a legacy floor, move the affected listener to a TLS 1.2-or-later policy and verify representative clients. Plan renewal before expiry and verify the full chain and identity after rotation. [IETF RFC 9325](https://www.rfc-editor.org/rfc/rfc9325)

## Results and limitations

See [verification](evidence/verification.md), the [legacy review](evidence/legacy.json), the [declared baseline](evidence/baseline.json) and the [observed handshake](evidence/loopback.json). A single handshake cannot determine the server's minimum version or full cipher inventory. The declared review relies on the accuracy of the manifest. The lab does not model public trust, revocation, TLS termination at a proxy, or every client configuration.

## Interview preparation

Explain how proof of one negotiated combination differs from proof of the full server policy. Trace SNI and hostname verification, and explain why connecting to an IP can still verify a DNS SAN. Discuss how client TLS library support limits interpretation of the observed version.

## Provenance

AI-assisted implementation, documentation and test execution for Peter Olaitan's portfolio. Peter's independent reproduction and review are pending.

## Upgrade verification

Declared manifests can include a protocol ceiling. Reversed bounds fail input validation, and renewal output distinguishes expiry from an approaching warning threshold. The live view records the verified leaf SHA-256 fingerprint. Loopback tests cover untrusted issuer and mismatched identity in addition to the successful handshake. The [modern manifest](lab/tls13-policy.json) is declared configuration evidence.

```sh
python3 -m tls_checker config lab/tls13-policy.json
python3 -m lab.demo
```

```mermaid
flowchart LR
    A[Declared JSON or localhost certificate] --> B[Validation or verified handshake] --> C[Protocol and renewal checks] --> D[Structured evidence]
```

[Current test transcript](evidence/test-run.txt)
