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
