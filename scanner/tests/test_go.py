"""Tests for the semantic Go (tree-sitter) detector."""
import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_go")

from shorsight.detectors.go import GoDetector
from shorsight.knowledge.base import default_knowledge_base


def _canons(src, path="m.go"):
    return {f.algorithm.canonical for f in
            GoDetector(default_knowledge_base()).scan(path, src) if f.algorithm}


def test_import_paths():
    src = ('package m\nimport ("crypto/sha256"; "crypto/aes"; "crypto/ed25519"; '
           '"golang.org/x/crypto/bcrypt")\n'
           'func f(){ sha256.Sum256(b); aes.NewCipher(k); ed25519.GenerateKey(r); '
           'bcrypt.GenerateFromPassword(p, 10) }\n')
    assert {"SHA-256", "AES", "Ed25519", "bcrypt"} <= _canons(src)


def test_rsa_size_from_call():
    src = 'package m\nimport "crypto/rsa"\nfunc f(){ rsa.GenerateKey(r, 4096) }\n'
    c = _canons(src)
    assert "RSA-4096" in c and "RSA" not in c   # generic placeholder dropped


def test_ecdsa_curve_and_gcm():
    src = ('package m\nimport ("crypto/ecdsa"; "crypto/elliptic"; "crypto/aes"; "crypto/cipher")\n'
           'func f(){ ecdsa.GenerateKey(elliptic.P384(), r); b,_ := aes.NewCipher(k); cipher.NewGCM(b) }\n')
    c = _canons(src)
    assert {"ECDSA", "EC-P384", "AES", "AES-GCM"} <= c


def test_crypto_hash_constant():
    # JWT libs reference crypto.SHA256 (the crypto.Hash enum) without importing crypto/sha256
    src = 'package m\nimport "crypto"\nvar h = crypto.SHA384\n'
    assert "SHA-384" in _canons(src)


def test_jose_alg_string_mining():
    # go-jose carries JOSE 'alg' constants as strings; ECDH-ES is done over raw curves
    src = ('package m\nimport "crypto/ecdsa"\nvar alg = "ECDH-ES"\n'
           'func f(){ _ = ecdsa.PublicKey{} }\n')
    assert "ECDH" in _canons(src)


def test_no_crypto_no_strings_mined():
    # a single algorithm string with no crypto import and no density -> not mined
    src = 'package m\nvar x = "ECDH-ES"\n'
    assert _canons(src) == set()


def test_string_density_without_crypto_import():
    # a pure alg-registry file (jwx style: many alg constants, no crypto import) is
    # mined via the density guard (>=2 distinct algorithm strings)
    src = ('package jwa\nconst (\n  X448 = "X448"\n  X25519 = "X25519"\n'
           '  ES256 = "ES256"\n)\n')
    c = _canons(src)
    assert {"X448", "X25519", "ECDSA"} <= c


def test_composite_curve_neutralized():
    # a composite EC canonical splits into the generic scheme + neutral EC-<curve>
    from shorsight.detectors import params
    kb = default_knowledge_base()
    composite = kb.by_canonical("ECDSA-P256")
    assert composite is not None
    assert params.neutralize_ec(composite) == ["ECDSA", "EC-P256"]


TLS_CONFIG = """package m
import "crypto/tls"
var weak = &tls.Config{
	MinVersion: tls.VersionTLS10,
	CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.CurveP384},
	CipherSuites: []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
}
"""


def test_tls_config():
    found = _canons(TLS_CONFIG)
    assert {"TLS1.0", "X25519MLKEM768", "SecP384r1MLKEM1024", "EC-P384", "3DES", "SHA-1",
            "RSA"} <= found
    assert not {"DES", "X25519", "ML-KEM-768", "ML-KEM-1024"} & found
    rsa = [f for f in GoDetector(default_knowledge_base()).scan("m.go", TLS_CONFIG)
           if f.algorithm and f.algorithm.canonical == "RSA"]
    assert [f.metadata["functions"] for f in rsa] == [["encrypt", "decrypt"]]


def test_tls_config_set_later_and_aliased():
    src = ('package m\nimport t "crypto/tls"\nfunc f(c *t.Config) {\n c.MaxVersion = t.VersionTLS11\n'
           ' suites := []uint16{t.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384}\n c.CipherSuites = suites\n}\n')
    assert {"TLS1.1", "ECDSA", "AES-256-GCM", "SHA-384"} <= _canons(src)


def test_tls_constants_without_a_setting():
    # a comparison and a name table configure nothing
    src = ('package m\nimport "crypto/tls"\nvar names = map[uint16]string{'
           'tls.TLS_RSA_WITH_RC4_128_SHA: "x", tls.VersionTLS10: "y"}\n'
           'func f(s tls.ConnectionState) bool { return s.Version < tls.VersionTLS12 }\n')
    assert _canons(src) == {"TLS"}


def test_stdlib_pqc():
    src = ('package m\nimport ("crypto/mlkem"; "crypto/mldsa")\n'
           'func f(k *mlkem.EncapsulationKey1024) { mlkem.GenerateKey768(); '
           'mldsa.GenerateKey(mldsa.MLDSA65()) }\n')
    assert _canons(src) == {"ML-KEM-768", "ML-KEM-1024", "ML-DSA-65"}


def test_tls_import_yields_a_valid_cbom():
    # the bare "TLS" of the import is a protocol; as an algorithm it broke the CycloneDX schema
    # and was reported as a policy violation of its own
    from shorsight.cbom import build_cbom
    from shorsight.cbom.validate import validate_cbom
    from shorsight.governance import default_config
    from shorsight.governance.compliance import check
    src = ('package main\nimport "crypto/tls"\n'
           'var c = &tls.Config{MinVersion: tls.VersionTLS13}\n')
    doc = build_cbom(GoDetector(default_knowledge_base()).scan("m.go", src), "app")
    assert validate_cbom(doc) == []
    kinds = {c["name"]: c["cryptoProperties"]["assetType"] for c in doc["components"]
             if c["type"] == "cryptographic-asset"}
    assert kinds["TLS"] == "protocol"
    result = check(doc, default_config("tr-02102").policy)
    assert "TLS" not in {v.component for v in result.violations}
