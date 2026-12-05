"""Detection tests for the generic Java/Go/C/C++/C#/Rust detector."""
import pytest

pytest.importorskip("tree_sitter")

from shorsight.knowledge.base import default_knowledge_base


def _canons(lang, grammar_mod, src):
    pytest.importorskip(grammar_mod)
    from shorsight.detectors.generic import GenericDetector
    findings = GenericDetector(lang, default_knowledge_base()).scan("t", src)
    return {f.algorithm.canonical for f in findings if f.algorithm}


def test_java_getinstance_strings():
    src = ('import javax.crypto.Cipher;\nimport java.security.MessageDigest;\n'
           'class X { void f() {\n'
           '  Cipher.getInstance("AES/GCM/NoPadding");\n'
           '  MessageDigest.getInstance("SHA-256");\n'
           '  java.security.Signature.getInstance("SHA256withRSA");\n} }')
    c = _canons("java", "tree_sitter_java", src)
    assert {"AES-GCM", "SHA-256", "RSA"} <= c


def test_go_import_paths_and_calls():
    src = ('package m\nimport ("crypto/sha256"; "crypto/rsa"; "crypto/ed25519"; "crypto/tls")\n'
           'func f(){ sha256.Sum256(b); rsa.GenerateKey(r,2048); ed25519.GenerateKey(r) }')
    c = _canons("go", "tree_sitter_go", src)
    assert {"SHA-256", "RSA-2048", "Ed25519", "TLS"} <= c   # key size read from the call


def test_c_openssl_function_names():
    src = ('#include <openssl/evp.h>\n'
           'void f(){ SHA256(d,n,o); MD5(d,n,o); EVP_aes_256_gcm(); EVP_des_ede3_cbc(); }')
    c = _canons("c", "tree_sitter_c", src)
    assert {"SHA-256", "MD5", "AES-256-GCM", "3DES"} <= c
    assert "SHA-1" not in c                       # no spurious SHA-1 from <sha.h> / 'sha'


def test_cpp_cryptopp_classes():
    src = ('#include <cryptopp/sha.h>\nvoid f(){ CryptoPP::SHA256 h; EVP_sha384(); }')
    c = _canons("cpp", "tree_sitter_cpp", src)
    assert {"SHA-256", "SHA-384"} <= c


def test_csharp_class_names():
    src = ('using System.Security.Cryptography;\n'
           'class X { void F(){ Aes.Create(); SHA256.HashData(d); new AesGcm(k); '
           'new RSACryptoServiceProvider(2048); ECDsa.Create(); } }')
    c = _canons("csharp", "tree_sitter_c_sharp", src)
    assert {"AES", "AES-GCM", "SHA-256", "RSA-2048", "ECDSA"} <= c


def test_rust_types_incl_pqc():
    src = ('use aes_gcm::Aes256Gcm;\nuse sha2::Sha256;\nuse ed25519_dalek::SigningKey;\n'
           'use ml_kem::MlKem768;\nfn f(){ Sha256::new(); MlKem768::generate(r); }')
    c = _canons("rust", "tree_sitter_rust", src)
    assert {"AES-256-GCM", "SHA-256", "Ed25519", "ML-KEM-768"} <= c
    assert "SHA-1" not in c                        # 'sha2' must not match SHA-1


def test_rsa_numeric_key_size_same_call():
    # Go / C / C# / Rust: size is an argument of the RSA call itself
    assert "RSA-4096" in _canons("go", "tree_sitter_go",
        'package m\nimport "crypto/rsa"\nfunc f(){ rsa.GenerateKey(r, 4096) }')
    assert "RSA-2048" in _canons("c", "tree_sitter_c",
        '#include <openssl/rsa.h>\nvoid f(){ RSA_generate_key(2048,e,0,0); }')
    assert "RSA-3072" in _canons("csharp", "tree_sitter_c_sharp",
        'using System.Security.Cryptography;\nclass X{void F(){ new RSACryptoServiceProvider(3072); }}')


def test_rsa_numeric_key_size_java_initialize():
    c = _canons("java", "tree_sitter_java",
        'import java.security.KeyPairGenerator;\nclass X{ void f() throws Exception {\n'
        '  KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n  g.initialize(1024);\n} }')
    assert "RSA-1024" in c and "RSA" not in c     # generic RSA replaced by the sized one


def test_relevance_gate_skips_non_crypto_files():
    # imports only 'fmt'; an identifier 'aes' must NOT be reported (file isn't crypto-relevant)
    src = 'package m\nimport "fmt"\nfunc f(){ aes := 1; fmt.Println(aes) }'
    assert _canons("go", "tree_sitter_go", src) == set()
