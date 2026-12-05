"""Tests for the semantic Java (tree-sitter) detector."""
import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_java")

from shorsight.detectors.java import JavaDetector
from shorsight.knowledge.base import default_knowledge_base

_IMPORTS = "import javax.crypto.Cipher;\nimport java.security.*;\nimport javax.crypto.Mac;\n"


def _canons(body, path="X.java"):
    src = _IMPORTS + "class X { void f() throws Exception {\n" + body + "\n} }"
    return {f.algorithm.canonical for f in
            JavaDetector(default_knowledge_base()).scan(path, src) if f.algorithm}


def test_cipher_getinstance_gcm():
    assert "AES-GCM" in _canons('Cipher.getInstance("AES/GCM/NoPadding");')


def test_signature_decomposes():
    c = _canons('Signature.getInstance("SHA384withECDSA");')
    assert {"SHA-384", "ECDSA"} <= c


def test_rsa_size_from_initialize():
    c = _canons('KeyPairGenerator k = KeyPairGenerator.getInstance("RSA");\nk.initialize(2048);')
    assert "RSA-2048" in c and "RSA" not in c


def test_ec_curve_from_genparameterspec():
    c = _canons('var s = new ECGenParameterSpec("secp521r1");')
    assert "EC-P521" in c


def test_bouncycastle_class_name():
    assert "SHA-256" in _canons('var d = new org.bouncycastle.crypto.digests.SHA256Digest();')


def test_jwa_token_decomposition():
    # jjwt-style: the JWA token 'HS512' carries the algorithm, not "HmacSHA512"
    c = _canons('String alg = "HS512";')
    assert {"HMAC", "SHA-512"} <= c


def test_getinstance_ec_is_ecdsa():
    assert "ECDSA" in _canons('KeyPairGenerator.getInstance("EC");')


def test_relevance_gate():
    # no crypto import -> nothing is mined even if a crypto-looking string appears
    src = 'class X { String a = "AES/GCM/NoPadding"; String b = "HS512"; }'
    assert {f.algorithm.canonical for f in
            JavaDetector(default_knowledge_base()).scan("X.java", src) if f.algorithm} == set()


def test_identifier_type_mining_pbkdf2_and_curve():
    # algorithm carried as a class/enum, not a string: the PBKDF2 class, Curve.P_384
    c = _canons('byte[] k = PBKDF2.deriveKey(p);\nCurve crv = Curve.P_384;')
    assert "PBKDF2" in c and "EC-P384" in c


def test_lowercase_variable_not_mistaken():
    # a local variable named `dsa` (an ECDSA Signature object) must NOT yield DSA
    c = _canons('Signature dsa = Signature.getInstance("SHA256withECDSA");\ndsa.sign();')
    assert "ECDSA" in c and "DSA" not in c


def test_secp_string_neutralized():
    # secp256r1 (string or curve) -> neutral EC-P256, not composite ECDSA-P256
    c = _canons('String x = "secp256r1";')
    assert "EC-P256" in c and "ECDSA-P256" not in c


def test_from_scratch_impl_class_is_relevant():
    # a file with NO crypto import is still mined if it declares an algorithm-named
    # class (a from-scratch implementation, e.g. password4j's Blake2b)
    src = ("import java.util.Arrays;\n"
           "class Blake2b { byte[] digest(byte[] in){ return in; } }\n")
    c = {f.algorithm.canonical for f in
         JavaDetector(default_knowledge_base()).scan("Blake2b.java", src) if f.algorithm}
    assert "BLAKE2b" in c
