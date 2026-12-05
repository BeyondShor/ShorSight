"""Tests for the semantic Rust (tree-sitter) detector."""
import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_rust")

from shorsight.detectors.rust import RustDetector
from shorsight.knowledge.base import default_knowledge_base


def _canons(body, path="x.rs"):
    return {f.algorithm.canonical for f in
            RustDetector(default_knowledge_base()).scan(path, body) if f.algorithm}


def test_use_crate_and_type():
    c = _canons("use sha2::Sha256;\nuse aes_gcm::Aes256Gcm;\n"
                "fn f() { let _ = Sha256::new(); let _ = Aes256Gcm::new(k); }")
    assert {"SHA-256", "AES-256-GCM"} <= c


def test_rsa_size_from_literal():
    c = _canons("use rsa::RsaPrivateKey;\n"
                "fn f() { let k = RsaPrivateKey::new(&mut rng, 3072usize).unwrap(); }")
    assert "RSA-3072" in c
    assert "RSA" not in c          # generic collapsed into the sized variant


def test_ed25519_and_x25519():
    c = _canons("use ed25519_dalek::SigningKey;\nuse x25519_dalek::EphemeralSecret;\n"
                "fn f() { let _ = SigningKey::generate(&mut r); }")
    assert {"Ed25519", "X25519"} <= c


def test_p256_ecdsa_curve_neutralized():
    c = _canons("use p256::ecdsa::SigningKey;\nfn f() { let _ = SigningKey::random(&mut r); }")
    assert "ECDSA" in c and "EC-P256" in c


def test_dh_prefixed_kem_is_not_finite_field_dh():
    # HPKE `DhP256HkdfSha256` is elliptic-curve DH over P-256, not finite-field DH.
    c = _canons("use p256::PublicKey;\ntype Kem = hpke::kem::DhP256HkdfSha256;")
    assert "DH" not in c
    assert {"EC-P256", "HKDF", "SHA-256"} <= c


def test_chacha_rng_is_not_aead():
    # `ChaCha20Rng` is a CSPRNG; it must not be read as ChaCha20-Poly1305 AEAD.
    c = _canons("use sha2::Sha256;\nuse rand_chacha::ChaCha20Rng;\n"
                "fn f() { let mut r = ChaCha20Rng::from_entropy(); }")
    assert "ChaCha20-Poly1305" not in c


def test_irrelevant_file_yields_nothing():
    # no crypto crate in any `use` -> file is not relevant, emit nothing.
    assert _canons("use std::collections::HashMap;\nstruct Sha256Thing;") == set()


def test_pq_kem():
    assert "ML-KEM-768" in _canons("use ml_kem::MlKem768;\nfn f() { let _ = MlKem768::generate(&mut r); }")
