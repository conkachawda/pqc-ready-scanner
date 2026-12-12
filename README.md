# PQC Ready Scanner

**Status: v0.1 scaffold (11 December 2026).** An open-source post-quantum readiness scanner for small organisations: it finds quantum-vulnerable cryptography in codebases, checks TLS endpoints, scores "harvest now, decrypt later" exposure, and ships with a plain-English migration playbook mapped to the NIST post-quantum standards. This scaffold contains a working pattern-based codebase scanner, a TLS inspection stub, risk-scoring logic, sample fixtures, and tests. It has no external users yet and makes no completeness claims — pattern scanning is a starting inventory, not a cryptographic audit.

## Why

Most small organisations cannot say where RSA, elliptic-curve, or Diffie–Hellman cryptography sits in their systems, so they cannot plan a post-quantum migration. Enterprise CBOM platforms exist; free, small-team tooling largely does not. Data encrypted today with quantum-vulnerable algorithms can be harvested now and decrypted later, which makes inventory the first migration step, not an optional extra.

## What v0.1 does

- **Codebase scanner (working):** scans Python and JavaScript/TypeScript sources plus common config files for quantum-vulnerable patterns — RSA key generation/use, ECDSA/ECDH, finite-field Diffie–Hellman, DSA, and weak hashes (MD5/SHA1) in security contexts. Output: findings with file, line, rule, severity, and a NIST-mapped recommendation, as text or JSON.
- **Risk scoring (working, simple):** combines finding severity with data sensitivity and retention period into a 0–100 exposure score and band, so teams fix the highest-exposure items first.
- **TLS checker (stub):** connects to a TLS endpoint and reports protocol version and cipher. Certificate key-algorithm classification and hybrid post-quantum group detection (e.g. X25519MLKEM768) are structured stubs pending a certificate-parsing dependency — see `tls_check.py`.
- **Migration playbook (outline):** maps each finding class to ML-KEM (FIPS 203), ML-DSA (FIPS 204), and SLH-DSA (FIPS 205), with hybrid-deployment steps and a 90-day checklist. See `playbook/migration-playbook-outline.md`.

## Run it

No third-party dependencies. Python 3.10+.

```bash
cd pqc-ready-scanner
PYTHONPATH=src python3 -m unittest discover -s tests -v

# Scan the bundled vulnerable fixture
PYTHONPATH=src python3 -m pqc_ready_scanner.cli scan fixtures --format text

# Scan your own codebase, JSON output
PYTHONPATH=src python3 -m pqc_ready_scanner.cli scan /path/to/repo --format json

# Score findings with data context (sensitivity 1-5, retention years)
PYTHONPATH=src python3 -m pqc_ready_scanner.cli scan /path/to/repo --sensitivity 4 --retention-years 10

# TLS endpoint stub check (only scan endpoints you own or may test)
PYTHONPATH=src python3 -m pqc_ready_scanner.cli tls example.com
```

## Scope and limits

- Pattern-based detection finds likely usage; it does not prove exploitability and can miss indirect library calls. Treat output as an inventory to review, not a verdict.
- Languages in v0.1: Python, JavaScript/TypeScript, plus YAML/JSON/TOML config patterns.
- Only scan codebases and endpoints you own or have permission to test.
- No automated code rewriting in v1 scope.

## Roadmap

- **v0.1 (this scaffold):** rule engine, CLI, fixtures, scoring, TLS stub, playbook outline, tests.
- **v0.2:** certificate key-algorithm parsing, hybrid PQC group detection, CBOM-style JSON/CSV inventory export, dependency-manifest scanning.
- **v0.3:** false-positive tuning on real codebases, playbook v1 with worked examples, external tester round.
- **v1.0:** public release with documented rules, sample reports, and a short findings report on public test endpoints (aggregate only).

## Licence

MIT — see [`LICENSE`](LICENSE).
