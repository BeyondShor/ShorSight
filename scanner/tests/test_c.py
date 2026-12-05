"""Tests for the semantic C (tree-sitter) detector."""
import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_c")

from shorsight.detectors.c import CDetector
from shorsight.knowledge.base import default_knowledge_base


def _canons(body, path="x.c", incl="#include <openssl/evp.h>\n"):
    return {f.algorithm.canonical for f in
            CDetector(default_knowledge_base()).scan(path, incl + body) if f.algorithm}


def test_openssl_evp_calls():
    c = _canons("int m(){ EVP_sha256(); EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), 0,k,iv); }")
    assert {"SHA-256", "AES-256-GCM"} <= c


def test_nid_curve_and_rsa_size():
    c = _canons("int m(){ EC_KEY_new_by_curve_name(NID_secp384r1);"
                " EVP_PKEY_CTX_set_rsa_keygen_bits(p, 2048); }")
    assert "EC-P384" in c and "RSA-2048" in c and "RSA" not in c


def test_openssl_dh_is_finite_field():
    assert "DH" in _canons("int m(){ DH_generate_key(dh); }", incl="#include <openssl/dh.h>\n")


def test_libsodium_secretbox_and_sign():
    c = _canons("int m(){ crypto_secretbox_easy(c,m,l,n,k); crypto_sign_detached(s,0,m,l,sk);"
                " crypto_pwhash(k,32,p,pl,salt,3,1,2); }", incl="#include <sodium.h>\n")
    assert {"XSalsa20-Poly1305", "Ed25519", "Argon2"} <= c


def test_nacl_crypto_dh_x25519_is_not_finite_field_dh():
    c = _canons("int m(){ crypto_dh_x25519(out, sk, pk); }", incl="#include <sodium.h>\n")
    assert "X25519" in c and "DH" not in c


def test_arc4random_is_not_rc4():
    assert "RC4" not in _canons("int m(){ arc4random_buf(buf, len); }")


def test_openssl_no_feature_flag_skipped():
    # OPENSSL_NO_DES is a *negative* build flag, not a use of DES.
    assert "DES" not in _canons("#ifndef OPENSSL_NO_DES\nint m(){ x(); }\n#endif\n")


def test_cng_bcrypt_is_not_password_hash():
    c = _canons("int m(){ BCryptGenRandom(0, out, n, BCRYPT_USE_SYSTEM_PREFERRED_RNG); }")
    assert "bcrypt" not in c


def test_string_mining_protocol_names():
    c = _canons('const char *c = "chacha20-poly1305@openssh.com";\n'
                'const char *k = "diffie-hellman-group14-sha256";')
    assert {"ChaCha20-Poly1305", "DH", "SHA-256"} <= c


def test_density_relevance_without_crypto_include():
    # a cipher-table file whose only crypto include is a local wrapper is still
    # relevant when it names several algorithms.
    src = ('#include "compat.h"\n'
           'const char *ciphers[] = {"aes256-ctr", "aes128-gcm", "chacha20-poly1305"};')
    c = {f.algorithm.canonical for f in
         CDetector(default_knowledge_base()).scan("t.c", src) if f.algorithm}
    assert {"AES-256-CTR", "AES-128-GCM", "ChaCha20-Poly1305"} <= c


def test_irrelevant_file_yields_nothing():
    src = '#include <stdio.h>\nint main(){ printf("aes is a cipher"); }'
    assert {f.algorithm.canonical for f in
            CDetector(default_knowledge_base()).scan("x.c", src) if f.algorithm} == set()
