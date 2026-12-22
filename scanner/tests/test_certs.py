"""Tests for the X.509 certificate parser (crypto beyond source code)."""
import datetime

import pytest

pytest.importorskip("cryptography")

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID
from shorsight.cbom import build_cbom
from shorsight.cbom.validate import validate_cbom
from shorsight.detectors.certs import scan_certificate
from shorsight.governance import inventory
from shorsight.knowledge.base import default_knowledge_base
from shorsight.model import AssetType

_UTC = datetime.timezone.utc


def _cert(key, sign_hash, cn="example.com", not_after_days=365, encoding="pem"):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(_UTC)
    na = now + datetime.timedelta(days=not_after_days)
    nb = min(now - datetime.timedelta(days=1), na - datetime.timedelta(days=2))
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(nb).not_valid_after(na).sign(key, sign_hash))
    enc = serialization.Encoding.PEM if encoding == "pem" else serialization.Encoding.DER
    return cert.public_bytes(enc)


def _canons(data, path="c.pem"):
    return {f.algorithm.canonical for f in
            scan_certificate(path, default_knowledge_base(), data) if f.algorithm}


def test_rsa_cert_key_and_signature():
    data = _cert(rsa.generate_private_key(public_exponent=65537, key_size=2048), hashes.SHA256())
    c = _canons(data)
    assert "RSA-2048" in c and "SHA-256" in c
    assert "RSA" not in c                       # generic collapsed into the sized key


def test_ec_cert_curve_and_ecdsa():
    data = _cert(ec.generate_private_key(ec.SECP384R1()), hashes.SHA384())
    c = _canons(data)
    assert {"ECDSA", "EC-P384", "SHA-384"} <= c


def test_ed25519_cert():
    data = _cert(ed25519.Ed25519PrivateKey.generate(), None)
    assert "Ed25519" in _canons(data)


def test_der_encoding():
    data = _cert(rsa.generate_private_key(public_exponent=65537, key_size=2048),
                 hashes.SHA256(), encoding="der")
    assert "RSA-2048" in _canons(data, path="c.der")


def test_expiry_in_snippet():
    data = _cert(rsa.generate_private_key(public_exponent=65537, key_size=1024),
                 hashes.SHA256(), not_after_days=-10)
    findings = scan_certificate("old.pem", default_knowledge_base(), data)
    assert findings and all("EXPIRED" in f.location.snippet for f in findings)
    assert any(f.algorithm and f.algorithm.canonical == "RSA-1024" for f in findings)


def test_pem_bundle_multiple_certs():
    a = _cert(rsa.generate_private_key(public_exponent=65537, key_size=2048), hashes.SHA256(), cn="a")
    b = _cert(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256(), cn="b")
    c = _canons(a + b"\n" + b)
    assert {"RSA-2048", "ECDSA", "EC-P256"} <= c


def test_certificate_finding_and_component():
    """A cert becomes its own assetType=certificate component that references its algos."""
    data = _cert(rsa.generate_private_key(public_exponent=65537, key_size=2048),
                 hashes.SHA256(), cn="svc.example.com")
    findings = scan_certificate("s.pem", default_knowledge_base(), data)
    cert_f = [f for f in findings if f.asset_type == AssetType.CERTIFICATE]
    assert len(cert_f) == 1
    m = cert_f[0].metadata
    assert m["subjectName"] and m["subjectPublicKeyAlgorithm"] == "RSA-2048"
    assert m["notValidAfter"] and not m["expired"]

    cbom = build_cbom(findings, "t", sources=[{"label": "t", "kind": "local"}])
    assert not validate_cbom(cbom)                      # stays CycloneDX 1.7 valid
    certs = inventory.certificates(cbom)
    assert len(certs) == 1
    c = certs[0]
    assert c["subjectPublicKeyRef"] == "crypto/rsa-2048"
    assert c["signatureAlgorithmRef"] == "crypto/sha-256"
    # the referenced algorithm components actually exist -> refs resolve
    refs = {comp["bom-ref"] for comp in cbom["components"]}
    assert {c["subjectPublicKeyRef"], c["signatureAlgorithmRef"]} <= refs
    # CycloneDX 1.7: pubkey/signature are referenced via relatedCryptographicAssets and
    # the deprecated 1.6 *Ref fields are no longer emitted.
    cert_comp = next(comp for comp in cbom["components"]
                     if comp.get("cryptoProperties", {}).get("assetType") == "certificate")
    cp = cert_comp["cryptoProperties"]["certificateProperties"]
    assert "subjectPublicKeyRef" not in cp and "signatureAlgorithmRef" not in cp
    rca = {r["type"]: r["ref"] for r in cp["relatedCryptographicAssets"]}
    assert rca["publicKey"] == "crypto/rsa-2048" and rca["algorithm"] == "crypto/sha-256"
    # certificates are NOT double-counted as algorithm/protocol assets for governance
    assert all(a["assetType"] in ("algorithm", "protocol")
               for a in inventory.crypto_assets(cbom))


# --------------------------------------------------------------------------- #
# post-quantum certificates: identified by OID, not by key type
# --------------------------------------------------------------------------- #
def _der(tag, body):
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    ln = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(ln)]) + ln + body


def _der_oid(dotted):
    parts = [int(p) for p in dotted.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append((p & 0x7F) | 0x80)
            p >>= 7
        out.extend(reversed(chunk))
    return _der(0x06, bytes(out))


def _pqc_cert(spki_oid, sig_oid=None):
    """A minimal, structurally valid X.509 v3 certificate whose SubjectPublicKeyInfo and
    signature name `spki_oid`.

    Built by hand because neither OpenSSL 3.0 nor `cryptography` 48 can *issue* SLH-DSA /
    XMSS / HSS certificates — which is precisely the situation the OID fallback exists for:
    `cryptography` parses the structure but `public_key()` raises, so the algorithm has to
    come from the AlgorithmIdentifier. (Verified additionally against a real ML-DSA-65
    certificate, where `public_key()` succeeds but returns a type the parser cannot map.)
    """
    def seq(*items):
        return _der(0x30, b"".join(items))
    sigalg = seq(_der_oid(sig_oid or spki_oid))
    name = seq(_der(0x31, seq(_der_oid("2.5.4.3") + _der(0x0C, b"pqc.example"))))
    validity = seq(_der(0x17, b"260101000000Z"), _der(0x17, b"270101000000Z"))
    spki = seq(seq(_der_oid(spki_oid)), _der(0x03, b"\x00" + b"\x00" * 64))
    tbs = seq(_der(0xA0, _der(0x02, b"\x02")), _der(0x02, b"\x2a"),
              sigalg, name, validity, name, spki)
    return seq(tbs, sigalg, _der(0x03, b"\x00" + b"\xaa" * 32))


@pytest.mark.parametrize("oid,canonical,param_set", [
    ("2.16.840.1.101.3.4.3.18", "ML-DSA-65", "65"),               # FIPS 204, KB OID
    # FIPS 205: twelve KB entries, each with its own CSOR OID, so `parameter_set` is the
    # set itself ("SHA2-128s") exactly as it is "65" for ML-DSA — not the whole name
    ("2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128s", "SHA2-128s"),
    ("2.16.840.1.101.3.4.3.31", "SLH-DSA-SHAKE-256f", "SHAKE-256f"),
    ("1.3.6.1.5.5.7.6.34", "XMSS", None),                         # RFC 9802
    ("1.3.6.1.5.5.7.6.35", "XMSS", "XMSS^MT"),
    ("1.2.840.113549.1.9.16.3.17", "HSS", "HSS/LMS"),
])
def test_pqc_cert_resolved_by_oid(oid, canonical, param_set):
    """Without this path a PQC cert entered the inventory with *no* algorithm at all."""
    findings = scan_certificate("pqc.der", default_knowledge_base(), _pqc_cert(oid))
    algos = [f.algorithm for f in findings if f.algorithm]
    assert [a.canonical for a in algos] == [canonical]
    assert algos[0].parameter_set == param_set        # precise set survives into the CBOM
    assert algos[0].quantum.value == "safe"           # assessed like any other KB asset
    cert_f = next(f for f in findings if f.asset_type == AssetType.CERTIFICATE)
    assert cert_f.metadata["subjectPublicKeyAlgorithm"] == canonical
    assert cert_f.metadata["signatureAlgorithm"] == canonical


def test_pqc_cert_reaches_the_cbom():
    findings = scan_certificate("pqc.der", default_knowledge_base(),
                                _pqc_cert("2.16.840.1.101.3.4.3.20"))
    cbom = build_cbom(findings, "t", sources=[{"label": "t", "kind": "local"}])
    assert not validate_cbom(cbom)                   # stays CycloneDX 1.7 valid
    comp = next(c for c in cbom["components"]
                if c.get("cryptoProperties", {}).get("assetType") == "algorithm")
    props = comp["cryptoProperties"]["algorithmProperties"]
    assert props["parameterSetIdentifier"] == "SHA2-128s"


def test_certificate_and_source_agree_on_the_same_algorithm():
    """An algorithm must have one identity regardless of where it was found. When the twelve
    SLH-DSA parameter sets became their own KB entries, the OID table still resolved
    certificates to the *generic* entry — so one algorithm would have appeared twice in the
    inventory, once per evidence path, and split its risk and policy verdicts with it."""
    kb = default_knowledge_base()
    from_cert = next(f.algorithm for f
                     in scan_certificate("pqc.der", kb, _pqc_cert("2.16.840.1.101.3.4.3.20"))
                     if f.algorithm)
    from_kb = kb.normalize("slh_dsa_sha2_128s")          # what the source detectors resolve
    assert from_cert.canonical == from_kb.canonical == "SLH-DSA-SHA2-128s"


def test_unregistered_oid_is_not_invented():
    """The experimental 1.3.9999 arc (CBOM-Lens maps HQC there) is deliberately not adopted:
    an unknown OID must yield no algorithm rather than a guess."""
    findings = scan_certificate("hqc.der", default_knowledge_base(),
                                _pqc_cert("1.3.9999.6.1.1"))
    assert [f.algorithm for f in findings if f.algorithm] == []
    assert any(f.asset_type == AssetType.CERTIFICATE for f in findings)


def test_non_cert_pem_is_ignored():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    assert scan_certificate("key.pem", default_knowledge_base(), pem) == []


def test_key_usage_decides_between_signing_and_encryption():
    from shorsight.detectors.certs import cert_to_findings

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    now = datetime.datetime.now(datetime.timezone.utc)

    def asset(encipher):
        usage = x509.KeyUsage(True, False, encipher, False, False, False, False, False, False)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(1).not_valid_before(now)
                .not_valid_after(now + datetime.timedelta(days=90)).add_extension(usage, True)
                .sign(key, hashes.SHA256()))
        cbom = build_cbom(cert_to_findings(cert, "c.pem", default_knowledge_base()), "t")
        rsa_asset = next(a for a in inventory.crypto_assets(cbom) if a["name"] == "RSA")
        assert inventory.certificates(cbom)[0]["subjectPublicKeyRef"] == rsa_asset["ref"]
        return rsa_asset

    # "sha256WithRSAEncryption" names a signature, it must not make the key an encryption key
    assert asset(False)["role"] == "signature"
    assert asset(True)["role"] == "confidentiality"
