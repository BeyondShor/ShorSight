"""Smoke + behavioural tests for the Python detector and CBOM builder."""
from shorsight.cbom import build_cbom
from shorsight.cbom.validate import validate_cbom
from shorsight.detectors import PythonDetector
from shorsight.knowledge.base import default_knowledge_base


def _scan(src: str):
    kb = default_knowledge_base()
    return PythonDetector(kb).scan("t.py", src), kb


def test_is_test_file_detection():
    from shorsight.sources import is_test_file
    for name in ["test_foo.py", "foo_test.py", "crypto.test.ts", "Login.spec.ts",
                 "FooTests.java", "UserTest.kt", "testHelpers.ts"]:
        assert is_test_file(name), name
    for name in ["latest.js", "attestation.py", "contest.py", "crypto.ts",
                 "kyber.py", "testimony.ts"]:
        assert not is_test_file(name), name


def test_normalization_separator_insensitive():
    kb = default_knowledge_base()
    a = kb.normalize("AES-256-GCM")
    b = kb.normalize("aes256gcm")
    assert a is not None and b is not None
    assert a.canonical == b.canonical == "AES-256-GCM"


def test_detects_md5_as_broken():
    findings, _ = _scan("import hashlib\nh = hashlib.md5(b'x')\n")
    md5 = [f for f in findings if f.algorithm and f.algorithm.canonical == "MD5"]
    assert md5, "MD5 not detected"
    assert md5[0].algorithm.classical.value == "broken"


def test_detects_from_import_alias():
    findings, _ = _scan("from hashlib import sha256 as h\nh(b'x')\n")
    assert any(f.algorithm and f.algorithm.canonical == "SHA-256" for f in findings)


def test_rsa_is_quantum_unsafe():
    src = ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
           "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    findings, _ = _scan(src)
    rsa_f = [f for f in findings if f.algorithm and f.algorithm.name == "RSA"]
    assert rsa_f and rsa_f[0].algorithm.quantum.value == "unsafe"


def test_sink_detected():
    findings, _ = _scan("import requests\nrequests.post('https://x', data=b'')\n")
    assert any(f.is_sink for f in findings)


def test_string_arg_normalization():
    findings, _ = _scan("import hashlib\nhashlib.new('sha3-256')\n")
    assert any(f.algorithm and f.algorithm.canonical == "SHA3-256" for f in findings)


def test_rsa_key_size_is_read_from_args():
    src = ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
           "rsa.generate_private_key(public_exponent=65537, key_size=4096)\n")
    findings, _ = _scan(src)
    canon = {f.algorithm.canonical for f in findings if f.algorithm and f.algorithm.name == "RSA"}
    assert "RSA-4096" in canon and "RSA-2048" not in canon


def test_rsa_non_literal_size_is_generic_not_assumed():
    # key_size is a variable, not a literal -> must NOT be reported as RSA-2048
    src = ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
           "rsa.generate_private_key(public_exponent=65537, key_size=cfg.bits)\n")
    findings, _ = _scan(src)
    canon = {f.algorithm.canonical for f in findings if f.algorithm and f.algorithm.name == "RSA"}
    assert "RSA" in canon and "RSA-2048" not in canon


def test_aesgcm_symbol_is_generic_not_assumed_256():
    src = ("from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
           "AESGCM(key).encrypt(nonce, msg, None)\n")
    findings, _ = _scan(src)
    canon = {f.algorithm.canonical for f in findings if f.algorithm}
    assert "AES-GCM" in canon and "AES-256-GCM" not in canon


def test_weak_rsa_size_flagged():
    src = ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
           "rsa.generate_private_key(public_exponent=65537, key_size=1024)\n")
    findings, _ = _scan(src)
    rsa_f = [f for f in findings if f.algorithm and f.algorithm.canonical == "RSA-1024"]
    assert rsa_f and rsa_f[0].algorithm.classical.value == "weak"
    assert "CWE-326" in rsa_f[0].algorithm.cwe


def test_ec_curve_is_read_from_args():
    src = ("from cryptography.hazmat.primitives.asymmetric import ec\n"
           "ec.generate_private_key(ec.SECP384R1())\n")
    findings, _ = _scan(src)
    canon = {f.algorithm.canonical for f in findings if f.algorithm and f.algorithm.name == "EC"}
    assert "EC-P384" in canon


def test_pycryptodome_rsa_positional_size():
    src = "from Crypto.PublicKey import RSA\nRSA.generate(3072)\n"
    findings, _ = _scan(src)
    assert any(f.algorithm and f.algorithm.canonical == "RSA-3072" for f in findings)


def test_pqc_oqs_string_arg():
    findings, _ = _scan("import oqs\noqs.KeyEncapsulation('ML-KEM-768')\n")
    pqc = [f for f in findings if f.algorithm and f.algorithm.canonical == "ML-KEM-768"]
    assert pqc and pqc[0].algorithm.quantum.value == "safe"
    assert pqc[0].algorithm.family == "pqc"


def test_pqc_module_path_detection():
    src = "from pqcrypto.kem.kyber1024 import generate_keypair\ngenerate_keypair()\n"
    findings, _ = _scan(src)
    assert any(f.algorithm and f.algorithm.canonical == "ML-KEM-1024" for f in findings)


def test_cbom_is_valid_cyclonedx():
    findings, _ = _scan("import hashlib\nhashlib.md5(b'x')\n")
    cbom = build_cbom(findings, "t")
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.7"
    comp = next(c for c in cbom["components"] if c["name"] == "MD5")
    assert comp["type"] == "cryptographic-asset"
    assert comp["cryptoProperties"]["assetType"] == "algorithm"


def test_provenance_tagged_in_cbom():
    findings, _ = _scan("import hashlib\nhashlib.md5(b'x')\n")
    for f in findings:
        f.location.source, f.location.source_kind = "repoX", "repo"
    cbom = build_cbom(findings, "inv",
                      sources=[{"label": "repoX", "kind": "repo"},
                               {"label": "cap.pcap", "kind": "network"}])
    msrc = {p["value"] for p in cbom["metadata"]["properties"] if p["name"] == "crypto:source"}
    # both the finding source and the 0-finding capture are listed
    assert {"repoX (repo)", "cap.pcap (network)"} <= msrc
    md5 = next(c for c in cbom["components"] if c["name"] == "MD5")
    assert any(p == {"name": "crypto:source", "value": "repoX"} for p in md5["properties"])
    assert md5["evidence"]["occurrences"][0]["location"].startswith("repoX::")


def test_generated_cbom_passes_schema_validation():
    src = ("import hashlib, ssl, requests\n"
           "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
           "hashlib.md5(b'x')\n"
           "rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
           "ec.generate_private_key(ec.SECP384R1())\n"
           "requests.get('https://x')\n")
    findings, _ = _scan(src)
    cbom = build_cbom(findings, "demo")
    errors = validate_cbom(cbom)
    assert errors == [], f"schema violations: {errors}"


def test_pycryptodome_namespace_stays_covered():
    """The one real coverage gap the xgrep cross-check found was PyCryptodome's
    ``Crypto.*`` namespace: the symbol table mapped only a fraction of its modules. It was
    closed data-side in ``libraries.json``. That fix used to be held in place by the
    accuracy benchmark; this test carries the guard, so deleting an entry fails here."""
    kb = default_knowledge_base()
    expected = {
        "Crypto.Cipher.AES": "AES", "Crypto.Cipher.DES": "DES",
        "Crypto.Cipher.DES3": "3DES", "Crypto.Cipher.ARC2": "RC2",
        "Crypto.Cipher.ARC4": "RC4", "Crypto.Cipher.Blowfish": "Blowfish",
        "Crypto.Cipher.ChaCha20": "ChaCha20", "Crypto.Cipher.Salsa20": "Salsa20",
        "Crypto.PublicKey.RSA": "RSA", "Crypto.PublicKey.DSA": "DSA",
        "Crypto.PublicKey.ECC": "EC", "Crypto.Hash.MD5": "MD5",
        "Crypto.Hash.SHA1": "SHA-1", "Crypto.Hash.SHA256": "SHA-256",
        "Crypto.Hash.SHA512": "SHA-512", "Crypto.Hash.SHA3_256": "SHA3-256",
        "Crypto.Hash.SHAKE128": "SHAKE128", "Crypto.Hash.RIPEMD160": "RIPEMD-160",
        "Crypto.Hash.BLAKE2b": "BLAKE2b",
    }
    # the key types are constructed, not "new"-ed — use each module's real entry point
    call = {"Crypto.PublicKey.RSA": "generate(3072)",
            "Crypto.PublicKey.DSA": "generate(3072)",
            "Crypto.PublicKey.ECC": "generate(curve='P-256')"}
    missing = {}
    for symbol, algorithm in expected.items():
        module, name = symbol.rsplit(".", 1)
        findings = PythonDetector(kb).scan(
            "t.py", f"from {module} import {name}\n{name}.{call.get(symbol, 'new()')}\n")
        found = {f.algorithm.canonical for f in findings if f.algorithm}
        if not any(a == algorithm or a.startswith(algorithm + "-") for a in found):
            missing[symbol] = sorted(found)
    assert not missing, f"PyCryptodome coverage regressed: {missing}"


def test_component_order_is_deterministic():
    """Two scans of the same tree must emit their components in the same order, or two
    CBOMs of one target could not be diffed. Dict/set iteration is insertion-ordered in
    CPython, but a set built from unordered input is not — so pin the guarantee."""
    kb = default_knowledge_base()
    src = ("import hashlib\n"
           "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
           "hashlib.md5(b'x')\nhashlib.sha256(b'y')\nhashlib.sha1(b'z')\n"
           "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
           "ec.generate_private_key(ec.SECP384R1())\n")
    orders = set()
    for _ in range(5):
        findings = PythonDetector(kb).scan("app.py", src)
        cbom = build_cbom(findings, "svc", tool_version="t")
        orders.add(tuple(c["name"] for c in cbom["components"]))
    assert len(orders) == 1, f"component order varies between runs: {orders}"
