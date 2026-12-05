"""Tests for the semantic C# (tree-sitter) detector."""
import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_c_sharp")

from shorsight.detectors.csharp import CSharpDetector
from shorsight.knowledge.base import default_knowledge_base


def _canons(body, path="x.cs"):
    src = "using System.Security.Cryptography;\nclass C { void M() {\n" + body + "\n} }"
    return {f.algorithm.canonical for f in
            CSharpDetector(default_knowledge_base()).scan(path, src) if f.algorithm}


def test_bcl_types():
    c = _canons("var a = Aes.Create(); var h = SHA256.Create(); var t = TripleDES.Create();")
    assert {"AES", "SHA-256", "3DES"} <= c


def test_rsa_size_from_ctor():
    c = _canons("var r = new RSACryptoServiceProvider(3072);")
    assert "RSA-3072" in c and "RSA" not in c          # generic collapsed


def test_hmac_decomposition():
    assert {"HMAC", "SHA-512"} <= _canons("var m = new HMACSHA512(key);")


def test_aesgcm_collapses_generic_aes():
    c = _canons("var g = new AesGcm(key);")
    assert "AES-GCM" in c and "AES" not in c


def test_ecdsa_named_curve():
    c = _canons("var e = ECDsa.Create(ECCurve.NamedCurves.nistP384);")
    assert "ECDSA" in c and "EC-P384" in c


def test_ecdiffiehellman_is_ecdh_not_dh():
    c = _canons("var d = new ECDiffieHellmanCng();")
    assert "ECDH" in c and "DH" not in c


def test_rfc2898_is_pbkdf2():
    assert "PBKDF2" in _canons("var p = new Rfc2898DeriveBytes(pw, salt, 100000, HashAlgorithmName.SHA256);")


def test_cng_bcrypt_is_not_password_hash():
    # Windows CNG `BCrypt`/`BCRYPT_` API != the bcrypt password hash.
    c = _canons("BCrypt.BCryptOpenAlgorithmProvider(ref h, BCrypt.BCRYPT_AES_ALGORITHM, null, 0);")
    assert "bcrypt" not in c
    assert "AES" in c                                   # the AES constant is still real


def test_real_bcrypt_net_kept():
    src = "using BCrypt.Net;\nclass C { void M(){ var h = BCrypt.HashPassword(pw); } }"
    c = {f.algorithm.canonical for f in
         CSharpDetector(default_knowledge_base()).scan("x.cs", src) if f.algorithm}
    assert "bcrypt" in c


def test_factory_string():
    assert "SHA-1" in _canons('var x = CryptoConfig.CreateFromName("SHA1");')


def test_irrelevant_file_yields_nothing():
    src = "using System.Collections.Generic;\nclass Foo { void Bar(){ var sha256 = 1; } }"
    assert {f.algorithm.canonical for f in
            CSharpDetector(default_knowledge_base()).scan("x.cs", src) if f.algorithm} == set()
