"""TLS endpoint inspection (v0.1 stub).

Working today: TCP/TLS handshake reporting negotiated protocol and
cipher, plus a pure classification function for observations.
Stubbed pending a certificate-parsing dependency: certificate
key-algorithm extraction and hybrid post-quantum group detection
(e.g. X25519MLKEM768). Only inspect endpoints you own or may test.
"""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass, field


@dataclass
class TLSObservation:
    host: str
    port: int
    protocol: str | None = None
    cipher: str | None = None
    cert_key_algorithm: str | None = None  # stub: needs cert parsing (v0.2)
    pqc_groups_observed: list[str] = field(default_factory=list)  # stub (v0.2)
    error: str | None = None


@dataclass(frozen=True)
class TLSAssessment:
    band: str  # critical | high | medium | low | unknown
    findings: tuple[str, ...]


def inspect_tls(host: str, port: int = 443, timeout: float = 5.0) -> TLSObservation:
    """Open a TLS connection and report protocol + cipher. Never raises."""
    obs = TLSObservation(host=host, port=port)
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                obs.protocol = tls.version()
                cipher = tls.cipher()
                obs.cipher = cipher[0] if cipher else None
    except (OSError, ssl.SSLError) as exc:
        obs.error = f"{type(exc).__name__}: {exc}"
    return obs


def classify_tls(obs: TLSObservation) -> TLSAssessment:
    """Classify an observation into a migration-readiness band."""
    if obs.error:
        return TLSAssessment("unknown", (f"connection failed: {obs.error}",))
    findings: list[str] = []
    band = "low"
    if obs.protocol in ("TLSv1", "TLSv1.1", "SSLv3"):
        band = "critical"
        findings.append(f"legacy protocol negotiated: {obs.protocol}")
    elif obs.protocol == "TLSv1.2":
        band = "medium"
        findings.append("TLS 1.2 negotiated; TLS 1.3 preferred for PQC migration")
    elif obs.protocol == "TLSv1.3":
        findings.append("TLS 1.3 negotiated")
    if obs.cert_key_algorithm in ("RSA", "ECDSA", "EC"):
        band = "high" if band != "critical" else band
        findings.append(
            f"certificate key algorithm {obs.cert_key_algorithm} is quantum-vulnerable; "
            "plan ML-DSA (FIPS 204) migration"
        )
    if obs.pqc_groups_observed:
        findings.append(f"post-quantum groups observed: {', '.join(obs.pqc_groups_observed)}")
    else:
        findings.append("no post-quantum key-exchange group observed (v0.1 stub: group detection pending)")
        if band == "low":
            band = "medium"
    return TLSAssessment(band, tuple(findings))
