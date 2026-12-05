"""Extract real algorithm parameters (key size, curve) from call arguments.

Symbol matching alone cannot tell ``RSA-1024`` from ``RSA-4096`` — both are
``rsa.generate_private_key``. This module reads the actual literal arguments
from the AST so the *size* (which drives the security assessment) is captured.

Composed algorithms reuse the curated knowledge-base entry when one exists for
the resulting canonical name (so e.g. ``RSA-2048`` stays consistent), and are
synthesized with size-derived assessment otherwise (``RSA-4096``, ``EC-P384``).
"""
from __future__ import annotations

import ast

from ..model import ClassicalStatus, CryptoAlgorithm, QuantumStatus

# curve identifier (lower-cased) -> (pretty name, bit size)
# pretty names use the dash-free "P256" style to match the knowledge base
# (e.g. ECDH-P256 / ECDSA-P256), so composed canonicals like EC-P384 align.
_CURVES = {
    "secp192r1": ("P192", 192), "prime192v1": ("P192", 192),
    "secp224r1": ("P224", 224),
    "secp256r1": ("P256", 256), "prime256v1": ("P256", 256),
    "p-256": ("P256", 256), "p256": ("P256", 256),
    "secp256k1": ("secp256k1", 256),
    "secp384r1": ("P384", 384), "p-384": ("P384", 384), "p384": ("P384", 384),
    "secp521r1": ("P521", 521), "p-521": ("P521", 521), "p521": ("P521", 521),
    "brainpoolp256r1": ("BP256", 256), "bp-256": ("BP256", 256),
    "brainpoolp320r1": ("BP320", 320), "bp-320": ("BP320", 320),
    "brainpoolp384r1": ("BP384", 384), "bp-384": ("BP384", 384),
    "brainpoolp512r1": ("BP512", 512), "bp-512": ("BP512", 512),
    # TLS 1.3 spellings of the same curves (RFC 8734)
    "brainpoolp256r1tls13": ("BP256", 256), "brainpoolp384r1tls13": ("BP384", 384),
    "brainpoolp512r1tls13": ("BP512", 512),
}


def _const_int(node: ast.AST) -> int | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, int) else None


def _name_of(node: ast.AST) -> str | None:
    """Name of a curve reference: SECP384R1(), SECP384R1, ec.SECP384R1, 'P-384'."""
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def int_kwarg(call: ast.Call, name: str) -> int | None:
    for kw in call.keywords:
        if kw.arg == name:
            return _const_int(kw.value)
    return None


def first_positional_int(call: ast.Call) -> int | None:
    for arg in call.args:
        v = _const_int(arg)
        if v is not None:
            return v
    return None


def find_curve(call: ast.Call) -> str | None:
    for node in list(call.args) + [kw.value for kw in call.keywords]:
        n = _name_of(node)
        if n and n.lower() in _CURVES:
            return n.lower()
    return None


def build_rsa(bits: int | None) -> CryptoAlgorithm:
    if not bits:
        # size not a literal in the source — do NOT assume a (safe) default,
        # which could mask a weak key; report generic RSA (size undetermined).
        return CryptoAlgorithm(
            canonical="RSA", name="RSA", primitive="pke", family="asymmetric",
            classical=ClassicalStatus.SECURE, quantum=QuantumStatus.UNSAFE,
            oid="1.2.840.113549.1.1.1",
            rationale="RSA of undetermined key size; broken by Shor's algorithm.")
    bits = int(bits)
    weak = bits < 2048
    return CryptoAlgorithm(
        canonical=f"RSA-{bits}", name="RSA", primitive="pke",
        parameter_set=str(bits), family="asymmetric",
        classical=ClassicalStatus.WEAK if weak else ClassicalStatus.SECURE,
        quantum=QuantumStatus.UNSAFE,
        cwe=["CWE-326"] if weak else [],
        rationale=(("Below the 2048-bit NIST minimum (<112-bit security); " if weak else "")
                   + "asymmetric — broken by Shor's algorithm on a quantum computer."),
        oid="1.2.840.113549.1.1.1",
    )


def neutralize_ec(algo: CryptoAlgorithm) -> list[str]:
    """Split a composite EC canonical (``ECDSA-P256``/``ECDH-P256``) into the generic
    scheme plus the neutral per-curve asset (``ECDSA`` + ``EC-P256``), matching the
    corpus convention. Returns the canonical(s) to emit; pass-through otherwise."""
    if algo.name in ("ECDSA", "ECDH") and algo.parameter_set and "-" in algo.canonical:
        return [algo.name, "EC" + algo.canonical[len(algo.name):]]
    return [algo.canonical]


def build_ec(curve: str | None, primitive: str = "key-agree",
             name: str = "EC") -> CryptoAlgorithm:
    if curve is None:
        return CryptoAlgorithm(
            canonical=name, name=name, primitive=primitive, family="asymmetric",
            classical=ClassicalStatus.SECURE, quantum=QuantumStatus.UNSAFE,
            rationale=("Elliptic-curve key of undetermined size (curve not statically "
                       "determinable); broken by Shor's algorithm."),
        )
    pretty, bits = _CURVES[curve]
    weak = 0 < bits < 256
    return CryptoAlgorithm(
        canonical=f"{name}-{pretty}", name=name, primitive=primitive,
        parameter_set=str(bits), family="asymmetric",
        classical=ClassicalStatus.WEAK if weak else ClassicalStatus.SECURE,
        quantum=QuantumStatus.UNSAFE,
        cwe=["CWE-326"] if weak else [],
        rationale=(("Curve below 256-bit strength; " if weak else "")
                   + "elliptic-curve — broken by Shor's algorithm."),
    )
