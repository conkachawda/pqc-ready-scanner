"""Sample vulnerable fixture — intentionally insecure test code.

Used only to exercise the scanner rules. Do not copy into real systems.
"""

import hashlib

from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, rsa


def make_keys():
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    dsa_key = dsa.generate_private_key(key_size=2048)
    dh_params = dh.generate_parameters(generator=2, key_size=2048)
    return rsa_key, ec_key, dsa_key, dh_params


def legacy_digest(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def old_signature_digest(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()
