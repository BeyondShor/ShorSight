"""Tests for the semantic C++ (tree-sitter) detector."""
import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_cpp")

from shorsight.detectors.cpp import CppDetector
from shorsight.knowledge.base import default_knowledge_base


def _canons(body, path="x.cpp", incl="#include <botan/rsa.h>\n"):
    return {f.algorithm.canonical for f in
            CppDetector(default_knowledge_base()).scan(path, incl + body) if f.algorithm}


def test_cryptopp_type_names():
    c = _canons("void f(){ SHA256 h; CryptoPP::AES::Encryption aes; }",
                incl="#include <cryptopp/aes.h>\n")
    assert {"SHA-256", "AES"} <= c


def test_botan_type_names():
    c = _canons("void f(){ Botan::RSA_PrivateKey rsa(rng, 3072);"
                " auto s = std::make_unique<Botan::SHA_256>(); }")
    assert {"RSA", "SHA-256"} <= c


def test_openssl_calls_in_cpp():
    c = _canons("void f(){ EVP_sha384(); EVP_aes_128_gcm(); }",
                incl="#include <openssl/evp.h>\n")
    assert {"SHA-384", "AES-128-GCM"} <= c


def test_inherits_c_family_libsodium():
    c = _canons("void f(){ crypto_sign_detached(s,0,m,l,sk); }",
                incl="#include <sodium.h>\n")
    assert "Ed25519" in c


def test_irrelevant_file_yields_nothing():
    src = '#include <vector>\nvoid f(){ std::vector<int> aes; }'
    assert {f.algorithm.canonical for f in
            CppDetector(default_knowledge_base()).scan("x.cpp", src) if f.algorithm} == set()
