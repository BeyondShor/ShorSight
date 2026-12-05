"""crypto:confidence evidence grading.

Levels, weakest -> strongest:
  name-only : bare string/identifier match (generic detector)
  resolved  : an import/symbol was resolved, no source literal involved
  literal   : a source literal (numeric size, curve, mode, or naming string)
              pinned the algorithm / its parameters
The asset-level grade is the strongest grade across the asset's occurrences.
"""
from shorsight.cbom import build_cbom
from shorsight.detectors import PythonDetector
from shorsight.knowledge.base import default_knowledge_base


def _confidence_by_asset(src: str, filename: str = "t.py") -> dict[str, str]:
    kb = default_knowledge_base()
    findings = PythonDetector(kb).scan(filename, src)
    cbom = build_cbom(findings, "t")
    out = {}
    for comp in cbom["components"]:
        if comp.get("type") == "cryptographic-asset":
            props = {p["name"]: p["value"] for p in comp.get("properties", [])}
            out[comp["name"]] = props.get("crypto:confidence")
    return out


def test_literal_from_call_argument():
    # key_size read from a real literal -> strongest grade
    conf = _confidence_by_asset(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
    )
    assert conf.get("RSA-2048") == "literal", conf


def test_resolved_symbol_without_literal():
    # hashlib.sha256 resolves a symbol; the '256' is intrinsic, not read -> resolved
    conf = _confidence_by_asset("import hashlib\nhashlib.sha256(b'x')\n")
    assert conf.get("SHA-256") == "resolved", conf


def test_string_argument_is_literal():
    # algorithm pinned by a source string literal -> literal
    conf = _confidence_by_asset("import hashlib\nhashlib.new('sha256')\n")
    assert conf.get("SHA-256") == "literal", conf


def test_asset_grade_is_max_across_occurrences():
    # one resolved + one literal occurrence of SHA-256 -> asset grade is literal
    conf = _confidence_by_asset(
        "import hashlib\nhashlib.sha256(b'x')\nhashlib.new('sha256')\n"
    )
    assert conf.get("SHA-256") == "literal", conf


def test_generic_detector_is_name_only():
    from shorsight.detectors.generic import GenericDetector
    kb = default_knowledge_base()
    # a Go file using crypto/aes -> generic (string/identifier) detector
    src = 'package main\nimport "crypto/aes"\nfunc main() { aes.NewCipher(key) }\n'
    findings = GenericDetector("go", kb).scan("main.go", src)
    cbom = build_cbom(findings, "t")
    crypto = [c for c in cbom["components"] if c.get("type") == "cryptographic-asset"]
    assert crypto, "generic detector found no crypto asset"
    for c in crypto:
        props = {p["name"]: p["value"] for p in c.get("properties", [])}
        assert props.get("crypto:confidence") == "name-only", c["name"]


# --- usage-derived primitive and NIST levels (2026-11) -------------------------

def _algo_props(src, canon, path="w.ts"):
    import pytest
    pytest.importorskip("tree_sitter_typescript")
    from shorsight.detectors.javascript import JavaScriptDetector
    from shorsight.knowledge.base import default_knowledge_base
    findings = JavaScriptDetector(default_knowledge_base()).scan(path, src)
    cbom = build_cbom(findings, "t")
    comp = next(c for c in cbom["components"] if c.get("bom-ref") == f"crypto/{canon.lower()}")
    return comp["cryptoProperties"]["algorithmProperties"]


def test_curve_used_only_for_signing_is_a_signature_curve():
    src = ("import { p256 } from '@noble/curves/nist.js';\n"
           "const sig = p256.sign(h, sk);\nconst ok = p256.verify(sig, h, pk);\n")
    assert _algo_props(src, "EC-P256")["primitive"] == "signature"


def test_curve_used_for_ecdh_stays_key_agreement():
    src = "const crypto = require('crypto');\nconst e = crypto.createECDH('prime256v1');\n"
    assert _algo_props(src, "EC-P256", path="k.js")["primitive"] == "key-agree"


def test_aes_256_is_nist_category_5():
    src = "import crypto from 'crypto';\ncrypto.createCipheriv('aes-256-gcm', k, iv);\n"
    assert _algo_props(src, "AES-256-GCM", path="c.js")["nistQuantumSecurityLevel"] == 5
