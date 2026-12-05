"""Tests for the semantic PHP (tree-sitter) detector."""
import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_php")

from shorsight.detectors.php import PhpDetector
from shorsight.knowledge.base import default_knowledge_base


def _canons(body, path="x.php"):
    src = "<?php\n" + body
    return {f.algorithm.canonical for f in
            PhpDetector(default_knowledge_base()).scan(path, src) if f.algorithm}


def test_openssl_cipher_string():
    c = _canons("$x = openssl_encrypt($d, 'aes-256-gcm', $k);\n"
                "$y = openssl_decrypt($d, 'des-ede3-cbc', $k);")
    assert "AES-256-GCM" in c and "3DES" in c


def test_hash_and_hmac():
    c = _canons("$h = hash('sha256', $d);\n$m = hash_hmac('sha512', $d, $k);")
    assert {"SHA-256", "HMAC", "SHA-512"} <= c


def test_pbkdf2():
    assert "PBKDF2" in _canons("$k = hash_pbkdf2('sha256', $pw, $salt, 100000);")


def test_password_hash_constants():
    assert "Argon2" in _canons("$h = password_hash($pw, PASSWORD_ARGON2ID);")
    assert "bcrypt" in _canons("$h = password_hash($pw, PASSWORD_BCRYPT);")


def test_plain_hash_functions():
    c = _canons("echo md5($x); echo sha1($y);")
    assert "MD5" in c and "SHA-1" in c


def test_sodium_family():
    c = _canons("sodium_crypto_sign_detached($m, $sk);\n"
                "sodium_crypto_box($d, $n, $kp);\n"
                "sodium_crypto_secretbox($d, $n, $k);\n"
                "sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($d, $a, $n, $k);\n"
                "sodium_crypto_pwhash($l, $pw, $salt, $o, $m2);\n"
                "sodium_crypto_generichash($d);")
    assert {"Ed25519", "X25519", "XSalsa20-Poly1305", "ChaCha20-Poly1305",
            "Argon2", "BLAKE2b"} <= c


def test_use_phpseclib_library():
    c = _canons("use phpseclib3\\Crypt\\RSA;\nuse phpseclib3\\Crypt\\AES;\n$r = RSA::createKey();")
    assert {"RSA", "AES"} <= c


def test_mcrypt_legacy_constants():
    c = _canons("$x = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $k, $d, MCRYPT_MODE_CBC);\n"
                "$y = mcrypt_encrypt(MCRYPT_BLOWFISH, $k, $d, MCRYPT_MODE_ECB);")
    assert "AES" in c and "Blowfish" in c


def test_openssl_keytype_constant():
    assert "ECDSA" in _canons("$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC]);")
