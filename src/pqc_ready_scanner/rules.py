"""Detection rules for quantum-vulnerable and weak cryptography.

Each rule maps a code pattern to an algorithm family, a severity, and
the NIST post-quantum replacement direction. Rules are intentionally
conservative and explainable; v0.2 adds dependency-manifest rules and
certificate parsing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    algorithm: str
    severity: str  # critical | high | medium | low
    quantum_vulnerable: bool
    pattern: re.Pattern[str]
    recommendation: str
    rationale: str


def _rule(
    rid: str,
    algorithm: str,
    severity: str,
    pattern: str,
    recommendation: str,
    rationale: str,
    quantum_vulnerable: bool = True,
) -> Rule:
    return Rule(
        id=rid,
        algorithm=algorithm,
        severity=severity,
        quantum_vulnerable=quantum_vulnerable,
        pattern=re.compile(pattern),
        recommendation=recommendation,
        rationale=rationale,
    )


RULES: tuple[Rule, ...] = (
    _rule(
        "PQC-RSA-001",
        "RSA",
        "critical",
        r"rsa\.generate_private_key|RSA\.generate|generateKeyPair(?:Sync)?\(\s*['\"]rsa['\"]|new\s+RSACryptoServiceProvider|KeyPairGenerator\.getInstance\(\s*\"RSA\"",
        "Plan migration to ML-KEM (FIPS 203) for key establishment and ML-DSA (FIPS 204) for signatures; use hybrid key exchange during transition.",
        "RSA key establishment and signatures are broken by Shor's algorithm on a cryptographically relevant quantum computer.",
    ),
    _rule(
        "PQC-RSA-002",
        "RSA",
        "high",
        r"PKCS1v15|PKCS1_OAEP|rsa\.sign|rsa\.verify|RSASSA|RS256|PS256",
        "Inventory RSA signature/encryption usage; migrate signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
        "RSA-based signatures and encryption are quantum-vulnerable.",
    ),
    _rule(
        "PQC-ECC-001",
        "ECDSA",
        "critical",
        r"ec\.generate_private_key|ECDSA|ES256|ES384|ES512|createSign\(\s*['\"]SHA(?:256|384|512)['\"]\s*\)\s*\.sign.*ec|secp256r1|secp384r1",
        "Migrate signatures to ML-DSA (FIPS 204); SLH-DSA (FIPS 205) where hash-based signatures are preferred.",
        "Elliptic-curve signatures are broken by Shor's algorithm.",
    ),
    _rule(
        "PQC-ECC-002",
        "ECDH/X25519",
        "critical",
        r"ECDH|x25519|X25519|derive_key.*ec|createECDH|prime256v1",
        "Move key agreement to hybrid ML-KEM (FIPS 203) + classical exchange during transition (e.g. X25519MLKEM768 in TLS).",
        "Elliptic-curve Diffie–Hellman is broken by Shor's algorithm; recorded sessions are harvest-now-decrypt-later exposed.",
    ),
    _rule(
        "PQC-DH-001",
        "Diffie-Hellman",
        "high",
        r"dh\.generate_parameters|DiffieHellman|createDiffieHellman|DHParameterSpec|ffdhe",
        "Replace finite-field DH with hybrid ML-KEM (FIPS 203) key establishment.",
        "Finite-field Diffie–Hellman is broken by Shor's algorithm.",
    ),
    _rule(
        "PQC-DSA-001",
        "DSA",
        "high",
        r"dsa\.generate_private_key|DSA\.generate|KeyPairGenerator\.getInstance\(\s*\"DSA\"",
        "Migrate signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
        "DSA is broken by Shor's algorithm.",
    ),
    _rule(
        "PQC-WEAK-001",
        "MD5",
        "medium",
        r"hashlib\.md5|createHash\(\s*['\"]md5['\"]|MessageDigest\.getInstance\(\s*\"MD5\"",
        "Replace MD5 with SHA-256 or SHA-3 for integrity; review any security reliance on MD5 digests.",
        "MD5 is collision-broken classically and must not anchor security decisions.",
        quantum_vulnerable=False,
    ),
    _rule(
        "PQC-WEAK-002",
        "SHA1",
        "medium",
        r"hashlib\.sha1|createHash\(\s*['\"]sha1['\"]|MessageDigest\.getInstance\(\s*\"SHA-?1\"|RS1|SHA1withRSA",
        "Replace SHA-1 with SHA-256 or SHA-3; re-issue SHA-1-based signatures.",
        "SHA-1 is collision-broken classically; signatures relying on it need replacement.",
        quantum_vulnerable=False,
    ),
    _rule(
        "PQC-TLS-001",
        "TLS legacy config",
        "high",
        r"TLSv1\.0|TLSv1\.1|SSLv3|ssl\.PROTOCOL_TLSv1\b|secureProtocol:\s*['\"]TLSv1",
        "Disable TLS 1.0/1.1 and SSL; require TLS 1.3 with hybrid post-quantum key exchange where supported.",
        "Legacy TLS versions predate modern key-exchange protections and complicate PQC migration.",
        quantum_vulnerable=False,
    ),
)
