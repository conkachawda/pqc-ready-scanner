"""Sample clean fixture — modern symmetric crypto and SHA-2/3 only.

Symmetric algorithms (AES) and SHA-256/SHA-3 are not quantum-vulnerable
in the Shor sense; Grover gives only a quadratic speedup, handled by
using 256-bit keys. Post-quantum key establishment is represented by a
placeholder comment for the migration target.
"""

import hashlib
import secrets


def session_token() -> str:
    return secrets.token_hex(32)


def integrity_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def strong_digest(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


# Migration target: hybrid key establishment with ML-KEM-768 (FIPS 203)
# combined with the existing classical exchange during transition.
