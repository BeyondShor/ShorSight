"""Tests for the TLS/SSH configuration parser."""
from shorsight.detectors.configs import is_config_file, scan_config
from shorsight.knowledge.base import default_knowledge_base


def _assets(text, path="sshd_config"):
    return {(f.asset_type.value, f.algorithm.canonical) for f in
            scan_config(path, default_knowledge_base(), text) if f.algorithm}


def test_is_config_file():
    assert is_config_file("sshd_config") and is_config_file("nginx.conf")
    assert is_config_file("openssl.cnf") and not is_config_file("main.py")


def test_sshd_ciphers_macs_kex():
    cfg = ("Ciphers chacha20-poly1305@openssh.com,aes256-ctr\n"
           "MACs hmac-sha2-512-etm@openssh.com\n"
           "KexAlgorithms sntrup761x25519-sha512,curve25519-sha256,diffie-hellman-group14-sha256\n"
           "HostKeyAlgorithms ssh-ed25519,rsa-sha2-512\n")
    a = {c for _, c in _assets(cfg)}
    assert {"ChaCha20-Poly1305", "AES-256-CTR", "HMAC", "SHA-512",
            "sntrup761x25519-sha512", "X25519", "DH", "Ed25519", "RSA"} <= a


def test_nginx_protocols_and_ciphers():
    cfg = ("ssl_protocols TLSv1.2 TLSv1.3;\n"
           "ssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384:!aNULL:!MD5';\n"
           "ssl_ecdh_curve X25519:secp384r1;\n")
    assets = _assets(cfg, path="nginx.conf")
    assert ("protocol", "TLS1.2") in assets and ("protocol", "TLS1.3") in assets
    assert {"AES-256-GCM", "ECDH", "ECDSA", "SHA-384", "X25519", "EC-P384"} <= {c for _, c in assets}
    assert "MD5" not in {c for _, c in assets}      # !MD5 is an exclusion, not a use


def test_weak_protocols_flagged():
    cfg = "SSLProtocol -all +TLSv1 +TLSv1.1\nSSLCipherSuite RC4-MD5\n"
    assets = _assets(cfg, path="ssl.conf")
    assert ("protocol", "TLS1.0") in assets and ("protocol", "TLS1.1") in assets
    assert {"RC4", "MD5"} <= {c for _, c in assets}


def test_openssl_cnf_minprotocol_and_ciphersuites():
    cfg = "MinProtocol = TLSv1.2\nCiphersuites = TLS_CHACHA20_POLY1305_SHA256\n"
    assets = _assets(cfg, path="openssl.cnf")
    assert ("protocol", "TLS1.2") in assets
    assert {"ChaCha20-Poly1305", "SHA-256"} <= {c for _, c in assets}


def test_irrelevant_conf_yields_nothing():
    # a .conf with no recognised crypto directive must stay silent
    assert _assets("worker_processes 4;\nlisten 80;\nroot /var/www;\n", path="app.conf") == set()
