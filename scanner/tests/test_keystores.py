"""Tests for the keystore / key-file parser."""
import datetime
import struct

import pytest

pytest.importorskip("cryptography")

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    pkcs12,
)
from cryptography.x509.oid import NameOID
from shorsight.detectors.keystores import scan_keystore
from shorsight.knowledge.base import default_knowledge_base

_UTC = datetime.timezone.utc


def _cert(key, h, cn="x"):
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(_UTC)
    return (x509.CertificateBuilder().subject_name(n).issuer_name(n)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365)).sign(key, h))


def _canons(path, data):
    return {f.algorithm.canonical for f in
            scan_keystore(path, default_knowledge_base(), data) if f.algorithm}


def test_pkcs12_key_and_cert():
    k = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    data = pkcs12.serialize_key_and_certificates(b"s", k, _cert(k, hashes.SHA256()), None, NoEncryption())
    c = _canons("store.p12", data)
    assert "RSA-3072" in c and "SHA-256" in c     # sized RSA built, not dropped


def test_pem_ec_private_key():
    k = ec.generate_private_key(ec.SECP256R1())
    data = k.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    assert {"EC-P256", "ECDSA"} <= _canons("server.key", data)


def test_pem_ed25519_public_key():
    pub = ed25519.Ed25519PrivateKey.generate().public_key()
    data = pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    assert "Ed25519" in _canons("id.key", data)


def test_jks_trusted_cert_extraction():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    der = _cert(key, hashes.SHA256(), "jks").public_bytes(Encoding.DER)

    def utf(s):
        b = s.encode()
        return struct.pack(">H", len(b)) + b

    blob = (b"\xfe\xed\xfe\xed" + struct.pack(">I", 2) + struct.pack(">I", 1)
            + struct.pack(">I", 2) + utf("alias") + struct.pack(">Q", 0)
            + utf("X.509") + struct.pack(">I", len(der)) + der)
    assert "RSA-2048" in _canons("app.jks", blob)


def test_garbage_file_is_safe():
    assert scan_keystore("x.key", default_knowledge_base(), b"\x00\x01not a key") == []
