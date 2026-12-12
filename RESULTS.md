# Results — corpus scan (public packages + fixtures)

> **Method note.** Pattern scan only (9 rules: RSA, ECDSA, ECDH/X25519, DH, DSA, MD5, SHA1, legacy TLS) over Python/JS/TS and config files. Findings are inventory signals for migration planning, not proof of exploitability; absence of findings is not proof of PQC readiness. HNDL scoring at sensitivity 4/5 and 10-year retention (crypto-library context: long-lived keys, recorded sessions). Corpus source was fetched legally from PyPI via `pip download` and scanned read-only; package versions: PyJWT 2.15.1, Paramiko 5.1.0, cryptography 51.0.1 (wheels as downloaded 11 Dec 2026).

## Corpus results

### cryptography (PyPI wheel source)

- Files in scan scope: 80; findings: 140 (139 quantum-vulnerable); bands: critical=139, high=0, medium=0, low=1.
- By rule: PQC-DH-001×1, PQC-ECC-001×71, PQC-ECC-002×42, PQC-RSA-001×1, PQC-RSA-002×24, PQC-WEAK-002×1.
- Highest exposure: [critical 94/100] PQC-ECC-001 (ECDSA) at `cryptography/hazmat/_oid.py:108` — ECDSA is quantum-vulnerable; sensitivity 4/5 and 10-year retention drive harvest-now-decrypt-later exposure.

| Score | Band | Rule | Algorithm | Location |
|---|---|---|---|---|
| 94 | critical | PQC-ECC-001 | ECDSA | `cryptography/hazmat/_oid.py:108` |
| 94 | critical | PQC-ECC-001 | ECDSA | `cryptography/hazmat/_oid.py:109` |
| 94 | critical | PQC-ECC-001 | ECDSA | `cryptography/hazmat/_oid.py:110` |
| 94 | critical | PQC-ECC-001 | ECDSA | `cryptography/hazmat/_oid.py:111` |
| 94 | critical | PQC-ECC-001 | ECDSA | `cryptography/hazmat/_oid.py:112` |
| 94 | critical | PQC-ECC-001 | ECDSA | `cryptography/hazmat/_oid.py:113` |
| 94 | critical | PQC-ECC-001 | ECDSA | `cryptography/hazmat/_oid.py:114` |
| 94 | critical | PQC-ECC-001 | ECDSA | `cryptography/hazmat/_oid.py:115` |
| 94 | critical | PQC-ECC-001 | ECDSA | `cryptography/hazmat/_oid.py:116` |
| 94 | critical | PQC-ECC-001 | ECDSA | `cryptography/hazmat/_oid.py:145` |
| 94 | critical | PQC-ECC-001 | ECDSA | `cryptography/hazmat/_oid.py:146` |
| 94 | critical | PQC-ECC-001 | ECDSA | `cryptography/hazmat/_oid.py:147` |
| 94 | critical | PQC-ECC-001 | ECDSA | `cryptography/hazmat/_oid.py:148` |
| 94 | critical | PQC-ECC-001 | ECDSA | `cryptography/hazmat/_oid.py:149` |
| 94 | critical | PQC-ECC-001 | ECDSA | `cryptography/hazmat/_oid.py:150` |
| … | | | | 125 further findings (run the CLI for the full list) |

### paramiko (PyPI wheel source)

- Files in scan scope: 42; findings: 108 (108 quantum-vulnerable); bands: critical=108, high=0, medium=0, low=0.
- By rule: PQC-ECC-001×45, PQC-ECC-002×60, PQC-RSA-001×1, PQC-RSA-002×2.
- Highest exposure: [critical 94/100] PQC-ECC-001 (ECDSA) at `paramiko/__init__.py:70` — ECDSA is quantum-vulnerable; sensitivity 4/5 and 10-year retention drive harvest-now-decrypt-later exposure.

| Score | Band | Rule | Algorithm | Location |
|---|---|---|---|---|
| 94 | critical | PQC-ECC-001 | ECDSA | `paramiko/__init__.py:70` |
| 94 | critical | PQC-ECC-001 | ECDSA | `paramiko/__init__.py:115` |
| 94 | critical | PQC-ECC-001 | ECDSA | `paramiko/client.py:34` |
| 94 | critical | PQC-ECC-001 | ECDSA | `paramiko/client.py:690` |
| 94 | critical | PQC-ECC-001 | ECDSA | `paramiko/client.py:730` |
| 94 | critical | PQC-ECC-001 | ECDSA | `paramiko/ecdsakey.py:20` |
| 94 | critical | PQC-ECC-001 | ECDSA | `paramiko/ecdsakey.py:41` |
| 94 | critical | PQC-ECC-001 | ECDSA | `paramiko/ecdsakey.py:43` |
| 94 | critical | PQC-ECC-001 | ECDSA | `paramiko/ecdsakey.py:68` |
| 94 | critical | PQC-ECC-001 | ECDSA | `paramiko/ecdsakey.py:70` |
| 94 | critical | PQC-ECC-001 | ECDSA | `paramiko/ecdsakey.py:71` |
| 94 | critical | PQC-ECC-001 | ECDSA | `paramiko/ecdsakey.py:97` |
| 94 | critical | PQC-ECC-001 | ECDSA | `paramiko/ecdsakey.py:99` |
| 94 | critical | PQC-ECC-001 | ECDSA | `paramiko/ecdsakey.py:103` |
| 94 | critical | PQC-ECC-001 | ECDSA | `paramiko/ecdsakey.py:105` |
| … | | | | 93 further findings (run the CLI for the full list) |

### pyjwt (PyPI wheel source)

- Files in scan scope: 12; findings: 29 (29 quantum-vulnerable); bands: critical=29, high=0, medium=0, low=0.
- By rule: PQC-ECC-001×19, PQC-RSA-002×10.
- Highest exposure: [critical 94/100] PQC-ECC-001 (ECDSA) at `jwt/algorithms.py:42` — ECDSA is quantum-vulnerable; sensitivity 4/5 and 10-year retention drive harvest-now-decrypt-later exposure.

| Score | Band | Rule | Algorithm | Location |
|---|---|---|---|---|
| 94 | critical | PQC-ECC-001 | ECDSA | `jwt/algorithms.py:42` |
| 94 | critical | PQC-ECC-001 | ECDSA | `jwt/algorithms.py:130` |
| 94 | critical | PQC-ECC-001 | ECDSA | `jwt/algorithms.py:131` |
| 94 | critical | PQC-ECC-001 | ECDSA | `jwt/algorithms.py:132` |
| 94 | critical | PQC-ECC-001 | ECDSA | `jwt/algorithms.py:134` |
| 94 | critical | PQC-ECC-001 | ECDSA | `jwt/algorithms.py:159` |
| 94 | critical | PQC-ECC-001 | ECDSA | `jwt/algorithms.py:160` |
| 94 | critical | PQC-ECC-001 | ECDSA | `jwt/algorithms.py:161` |
| 94 | critical | PQC-ECC-001 | ECDSA | `jwt/algorithms.py:163` |
| 94 | critical | PQC-ECC-001 | ECDSA | `jwt/algorithms.py:696` |
| 94 | critical | PQC-ECC-001 | ECDSA | `jwt/algorithms.py:761` |
| 94 | critical | PQC-ECC-001 | ECDSA | `jwt/algorithms.py:777` |
| 94 | critical | PQC-ECC-001 | ECDSA | `jwt/api_jwk.py:45` |
| 94 | critical | PQC-ECC-001 | ECDSA | `jwt/api_jwk.py:47` |
| 94 | critical | PQC-ECC-001 | ECDSA | `jwt/api_jwk.py:49` |
| … | | | | 14 further findings (run the CLI for the full list) |

### Synthetic consumer apps (generated fixtures)

- Files in scan scope: 3; findings: 13 (10 quantum-vulnerable); bands: critical=10, high=0, medium=1, low=2.
- By rule: PQC-ECC-001×2, PQC-ECC-002×3, PQC-RSA-001×2, PQC-RSA-002×3, PQC-TLS-001×1, PQC-WEAK-001×1, PQC-WEAK-002×1.
- Highest exposure: [critical 94/100] PQC-RSA-001 (RSA) at `auth_service.py:7` — RSA is quantum-vulnerable; sensitivity 4/5 and 10-year retention drive harvest-now-decrypt-later exposure.

| Score | Band | Rule | Algorithm | Location |
|---|---|---|---|---|
| 94 | critical | PQC-RSA-001 | RSA | `auth_service.py:7` |
| 94 | critical | PQC-ECC-001 | ECDSA | `auth_service.py:8` |
| 94 | critical | PQC-ECC-002 | ECDH/X25519 | `gateway.yaml:4` |
| 94 | critical | PQC-ECC-001 | ECDSA | `gateway.yaml:5` |
| 94 | critical | PQC-RSA-001 | RSA | `payments_api.js:3` |
| 94 | critical | PQC-ECC-002 | ECDH/X25519 | `payments_api.js:4` |
| 94 | critical | PQC-ECC-002 | ECDH/X25519 | `payments_api.js:5` |
| 84 | critical | PQC-RSA-002 | RSA | `auth_service.py:3` |
| 84 | critical | PQC-RSA-002 | RSA | `auth_service.py:14` |
| 84 | critical | PQC-RSA-002 | RSA | `gateway.yaml:5` |
| 38 | medium | PQC-TLS-001 | TLS legacy config | `gateway.yaml:3` |
| 23 | low | PQC-WEAK-001 | MD5 | `auth_service.py:11` |
| 23 | low | PQC-WEAK-002 | SHA1 | `payments_api.js:6` |

### Repo fixtures (vulnerable + clean)

- Files in scan scope: 4; findings: 10 (6 quantum-vulnerable); bands: critical=6, high=0, medium=0, low=4.
- By rule: PQC-DH-001×1, PQC-DSA-001×1, PQC-ECC-001×1, PQC-ECC-002×1, PQC-RSA-001×2, PQC-WEAK-001×2, PQC-WEAK-002×2.
- Highest exposure: [critical 94/100] PQC-RSA-001 (RSA) at `vulnerable_app.js:4` — RSA is quantum-vulnerable; sensitivity 4/5 and 10-year retention drive harvest-now-decrypt-later exposure.

| Score | Band | Rule | Algorithm | Location |
|---|---|---|---|---|
| 94 | critical | PQC-RSA-001 | RSA | `vulnerable_app.js:4` |
| 94 | critical | PQC-ECC-002 | ECDH/X25519 | `vulnerable_app.js:8` |
| 94 | critical | PQC-RSA-001 | RSA | `vulnerable_app.py:12` |
| 94 | critical | PQC-ECC-001 | ECDSA | `vulnerable_app.py:13` |
| 84 | critical | PQC-DSA-001 | DSA | `vulnerable_app.py:14` |
| 84 | critical | PQC-DH-001 | Diffie-Hellman | `vulnerable_app.py:15` |
| 23 | low | PQC-WEAK-001 | MD5 | `vulnerable_app.js:11` |
| 23 | low | PQC-WEAK-002 | SHA1 | `vulnerable_app.js:12` |
| 23 | low | PQC-WEAK-001 | MD5 | `vulnerable_app.py:20` |
| 23 | low | PQC-WEAK-002 | SHA1 | `vulnerable_app.py:24` |

## Summary

| Target | Findings | Quantum-vulnerable | Critical | High |
|---|---|---|---|---|
| cryptography (PyPI wheel source) | 140 | 139 | 139 | 0 |
| paramiko (PyPI wheel source) | 108 | 108 | 108 | 0 |
| pyjwt (PyPI wheel source) | 29 | 29 | 29 | 0 |
| Synthetic consumer apps (generated fixtures) | 13 | 10 | 10 | 0 |
| Repo fixtures (vulnerable + clean) | 10 | 6 | 6 | 0 |

## Interpretation

- **Crypto libraries concentrate the exposure.** RSA/ECDSA/ECDH patterns in library code are expected — these packages *implement* classical algorithms. The migration question for consumers is not 'does the library contain RSA' but 'which of my call sites, key sizes, and protocol negotiations depend on it, and does my pinned version support hybrid ML-KEM groups'. The scanner's value is the inventory, scored by data sensitivity and retention.
- **HNDL ordering:** key-establishment findings (ECDH/X25519, RSA key transport, DH) outrank signature findings for harvest-now-decrypt-later risk because recorded sessions can be decrypted retroactively; signatures matter most for long-lived artefacts (firmware, documents, tokens with long validity).
- **False-positive shape:** pattern matches include algorithm registries, test vectors, and algorithm-negotiation lists, not only live key generation. v0.2 adds call-site context (key generation vs reference), dependency-manifest rules, and certificate parsing to separate inventory noise from live exposure.
- **Band saturation at high sensitivity/retention:** at sensitivity 4/5 and 10-year retention, every critical-severity quantum-vulnerable finding scores 94/100 (40 severity + 24 sensitivity + 30 retention). The band therefore separates quantum-vulnerable from classical findings but does not rank within the critical set; v0.2 scoring should add call-site context (live key generation vs registry reference) and key-size/protocol-negotiation factors to restore within-band ordering.
- **Consumer call sites are the actionable inventory.** The synthetic consumer corpus (token-signing service, payments API, gateway config) shows the pattern a real migration programme triages first: deploy-time key generation, long-TTL token signatures, and legacy TLS floors — each with a named owner and a NIST-mapped replacement.
- **Fixtures behave as designed:** the vulnerable fixtures trigger the rule set and the clean fixtures return zero findings, which is the regression contract the test suite enforces.

## Reproduce

```bash
pip download --no-deps PyJWT paramiko cryptography -d /tmp/pqc-corpus/wheels
# unzip each wheel into /tmp/pqc-corpus/src/<package>/, then:
python3 demo/run_corpus_scan.py /tmp/pqc-corpus/src
# or scan any codebase directly:
PYTHONPATH=src python3 -m pqc_ready_scanner.cli scan <path> --sensitivity 4 --retention-years 10
```
