"""CycloneDX 1.7 cryptography registry mapping.

CycloneDX 1.7 introduced two openly-published registries — a standardized list of
**algorithm families** (`algorithmFamiliesEnum`) and of **elliptic curves**
(`ellipticCurvesEnum`) — and made `algorithmProperties.algorithmFamily` /
`algorithmProperties.ellipticCurve` reference them (deprecating the free-form `curve`).

This maps ShorSight's normalized canonical names onto those registry vocabularies so the
emitted CBOM carries the modern, tool-interoperable identifiers. Both resolvers are
**honest**: they return ``None`` when a canonical cannot be mapped to an *exact* registry
value (e.g. generic ``RSA`` — the registry only has the scheme-specific RSAES/RSASSA
families — or a bare ``EC`` key whose ECDH-vs-ECDSA role is unknown), rather than emitting
a wrong or invented value. The mapped values are checked against the bundled enums by
`self_check()` (exercised in the test-suite), so a typo can never ship a schema-invalid CBOM.
"""
from __future__ import annotations

from functools import lru_cache

from ..model import CryptoAlgorithm

# --------------------------------------------------------------------------- #
# algorithm family  (-> cryptography-defs.schema.json#/definitions/algorithmFamiliesEnum)
# --------------------------------------------------------------------------- #
# exact canonical -> family, for names that map unambiguously.
_FAMILY_EXACT: dict[str, str] = {
    "3DES": "3DES", "DES": "DES", "RC2": "RC2", "RC4": "RC4",
    "Blowfish": "Blowfish", "Twofish": "Twofish", "ARIA": "ARIA", "Camellia": "CAMELLIA",
    "Salsa20": "Salsa20", "XSalsa20-Poly1305": "Salsa20",
    "ChaCha20": "ChaCha20", "ChaCha20-Poly1305": "ChaCha20",
    "MD2": "MD2", "MD5": "MD5", "SHA-1": "SHA-1", "RIPEMD-160": "RIPEMD",
    "SHA-224": "SHA-2", "SHA-256": "SHA-2", "SHA-384": "SHA-2", "SHA-512": "SHA-2",
    "SHA-512/224": "SHA-2", "SHA-512/256": "SHA-2",
    "Streebog": "GOST", "GOST R 34.10": "GOST",
    "HMAC": "HMAC", "CMAC": "CMAC", "Poly1305": "Poly1305",
    "HKDF": "HKDF", "PBKDF2": "PBKDF2", "bcrypt": "bcrypt",
    "DSA": "DSA", "DH": "FFDH", "ElGamal": "ElGamal",
    "ECDSA": "ECDSA", "ECDH": "ECDH",
    "Ed25519": "EdDSA", "Ed448": "EdDSA", "X25519": "ECDH", "X448": "ECDH",
    "SLH-DSA": "SLH-DSA", "LMS": "LMS", "XMSS": "XMSS",
}
# prefix rules (checked after an exact miss) for sized/variant canonicals.
_FAMILY_PREFIX: list[tuple[str, str]] = [
    ("AES", "AES"),
    ("SHA3-", "SHA-3"), ("SHAKE", "SHA-3"),
    ("BLAKE2", "BLAKE2"), ("BLAKE3", "BLAKE3"),
    ("ML-KEM", "ML-KEM"), ("ML-DSA", "ML-DSA"),
    ("ECDH-", "ECDH"), ("ECDSA-", "ECDSA"),
]


def algorithm_family(algo: CryptoAlgorithm) -> str | None:
    """The CycloneDX 1.7 `algorithmFamily` for an algorithm, or None if not exact."""
    c = algo.canonical
    if c in _FAMILY_EXACT:
        return _FAMILY_EXACT[c]
    for prefix, fam in _FAMILY_PREFIX:
        if c.startswith(prefix):
            return fam
    return None


# --------------------------------------------------------------------------- #
# elliptic curve  (-> cryptography-defs.schema.json#/definitions/ellipticCurvesEnum)
# --------------------------------------------------------------------------- #
_CURVE: dict[str, str] = {
    "EC-P192": "nist/P-192", "EC-P224": "nist/P-224", "EC-P256": "nist/P-256",
    "EC-P384": "nist/P-384", "EC-P521": "nist/P-521",
    "ECDH-P256": "nist/P-256", "ECDSA-P256": "nist/P-256",
    "EC-secp256k1": "secg/secp256k1",
    "EC-BP256": "brainpool/brainpoolP256r1", "EC-BP384": "brainpool/brainpoolP384r1",
    "EC-BP512": "brainpool/brainpoolP512r1",
    "X25519": "other/Curve25519", "Ed25519": "other/Ed25519",
    "X448": "other/Curve448", "Ed448": "other/Ed448",
}


def elliptic_curve(algo: CryptoAlgorithm) -> str | None:
    """The CycloneDX 1.7 `ellipticCurve` registry id for an EC algorithm, or None."""
    return _CURVE.get(algo.canonical)


# --------------------------------------------------------------------------- #
# self-check: every mapped value must exist in the bundled 1.7 enums
# --------------------------------------------------------------------------- #
@lru_cache(maxsize=1)
def _enums() -> tuple[frozenset, frozenset]:
    import json
    from importlib import resources
    defs = json.loads(resources.files("shorsight.cbom.schema")
                      .joinpath("cryptography-defs.schema.json").read_text("utf-8"))
    fam = frozenset(defs["definitions"]["algorithmFamiliesEnum"]["enum"])
    cur = frozenset(defs["definitions"]["ellipticCurvesEnum"]["enum"])
    return fam, cur


def self_check() -> list[str]:
    """Return any mapped family/curve value that is not in the bundled 1.7 enum ([]=ok)."""
    fam_enum, cur_enum = _enums()
    bad = []
    for v in set(_FAMILY_EXACT.values()) | {f for _, f in _FAMILY_PREFIX}:
        if v not in fam_enum:
            bad.append(f"algorithmFamily '{v}' not in enum")
    for v in set(_CURVE.values()):
        if v not in cur_enum:
            bad.append(f"ellipticCurve '{v}' not in enum")
    return bad
