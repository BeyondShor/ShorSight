"""CycloneDX 1.7 registry adoption: algorithmFamily + ellipticCurve emission.

Verifies the mapping is (a) self-consistent with the bundled 1.7 enums, (b) emitted on
the right assets, (c) honest — a generic RSA/EC asset that has no exact registry family
does not get an invented one — and (d) that the resulting CBOM stays 1.7-schema-valid.
"""
from shorsight.cbom import build_cbom
from shorsight.cbom.registry import algorithm_family, elliptic_curve, self_check
from shorsight.cbom.validate import validate_cbom
from shorsight.detectors import PythonDetector
from shorsight.knowledge.base import default_knowledge_base

KB = default_knowledge_base()


def test_self_check_all_mapped_values_in_enums():
    assert self_check() == []


def test_family_and_curve_resolution():
    def a(canon):
        return KB.by_canonical(canon)
    assert algorithm_family(a("AES-256-GCM")) == "AES"
    assert algorithm_family(a("SHA-256")) == "SHA-2"
    assert algorithm_family(a("SHA3-256")) == "SHA-3"
    assert algorithm_family(a("ML-KEM-768")) == "ML-KEM"
    assert algorithm_family(a("ChaCha20-Poly1305")) == "ChaCha20"
    assert algorithm_family(a("ECDSA-P256")) == "ECDSA"
    assert elliptic_curve(a("ECDSA-P256")) == "nist/P-256"
    assert elliptic_curve(a("Ed25519")) == "other/Ed25519"
    assert elliptic_curve(a("X25519")) == "other/Curve25519"
    assert elliptic_curve(a("EC-P384")) == "nist/P-384"


def test_honest_omissions():
    # generic RSA has no scheme-specific family in the registry; a bare EC key's
    # ECDH-vs-ECDSA role is unknown -> no invented family; neither is a curve for AES.
    assert algorithm_family(KB.by_canonical("RSA-2048")) is None
    assert algorithm_family(KB.by_canonical("EC-P384")) is None
    assert elliptic_curve(KB.by_canonical("AES-256-GCM")) is None
    assert algorithm_family(KB.by_canonical("Argon2")) is None


def _crypto_props(cbom, canonical):
    for c in cbom["components"]:
        cp = c.get("cryptoProperties", {})
        if cp.get("assetType") == "algorithm" and c["bom-ref"].endswith(canonical.lower()):
            return cp["algorithmProperties"]
    return None


def test_new_fields_emitted_and_schema_valid():
    src = ("from cryptography.hazmat.primitives.asymmetric import ec\n"
           "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
           "import hashlib\n"
           "ec.generate_private_key(ec.SECP384R1())\n"
           "hashlib.sha256(b'x')\n")
    findings = PythonDetector(KB).scan("a.py", src)
    cbom = build_cbom(findings, "t")
    assert validate_cbom(cbom) == []                      # 1.7 schema-valid with new fields

    families = {c["cryptoProperties"]["algorithmProperties"].get("algorithmFamily")
                for c in cbom["components"]
                if c.get("cryptoProperties", {}).get("assetType") == "algorithm"}
    curves = {c["cryptoProperties"]["algorithmProperties"].get("ellipticCurve")
              for c in cbom["components"]
              if c.get("cryptoProperties", {}).get("assetType") == "algorithm"}
    assert "SHA-2" in families                            # from sha256
    assert "nist/P-384" in curves                         # from SECP384R1
