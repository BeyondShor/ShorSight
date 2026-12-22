"""Scanner depth: constants, mentions vs. use, text languages, commands, settings, coverage."""
import json

import pytest
from shorsight.cbom import build_cbom
from shorsight.cli import main
from shorsight.governance import default_config
from shorsight.governance.diff import compare
from shorsight.governance.inventory import coverage
from shorsight.scanner import scan_target


def _scan(tmp_path, name, text):
    root = tmp_path / "src"
    root.mkdir(exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return scan_target(str(root))


def _found(tmp_path, name, text):
    return {f.algorithm.canonical for f in _scan(tmp_path, name, text).findings if f.algorithm}


# --- constants -----------------------------------------------------------------------

@pytest.mark.parametrize(("name", "text"), [
    ("a.py", ("from cryptography.hazmat.primitives.asymmetric import rsa\nBITS = 1024\n"
             "def make(n=BITS):\n    return rsa.generate_private_key(65537, key_size=n)\n")),
    ("a.c", "#include <openssl/rsa.h>\n#define BITS 1024\nvoid f(){ RSA_generate_key_ex(r, BITS, e, 0); }"),
    ("a.go", ('package a\nimport "crypto/rsa"\nconst bits = 1024\n'
             "func f() { rsa.GenerateKey(rand.Reader, bits) }")),
    ("A.java", ("import java.security.*;\nclass A { static final int BITS = 1024; void f() {\n"
               'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(BITS); } }')),
    ("a.cs", ("using System.Security.Cryptography;\nclass A { const int Bits = 1024;\n"
             "void F() { var r = new RSACryptoServiceProvider(Bits); } }")),
    ("a.js", ("const crypto = require('crypto');\nconst BITS = 1024;\n"
             "crypto.generateKeyPairSync('rsa', { modulusLength: BITS });")),
    ("a.rs", ("use rsa::RsaPrivateKey;\nconst BITS: usize = 1024;\n"
             "fn f() { let k = RsaPrivateKey::new(&mut rng, BITS); }")),
])
def test_key_size_behind_a_constant(tmp_path, name, text):
    assert "RSA-1024" in _found(tmp_path, name, text)


def test_reassigned_names_are_not_guessed(tmp_path):
    py = ("import hashlib\nALG = 'md5'\nALG = pick()\nhashlib.new(ALG)\n"
          "def f(name):\n    return hashlib.new(name)\n")
    assert _found(tmp_path, "a.py", py) == set()
    c = "#include <openssl/rsa.h>\nvoid f(int bits){ RSA_generate_key_ex(r, bits, e, 0); }\nint bits = 1024;"
    assert "RSA-1024" not in _found(tmp_path, "a.c", c)


def test_algorithm_name_behind_a_constant(tmp_path):
    assert _found(tmp_path, "a.py", "import hashlib\nALG = 'md5'\nhashlib.new(ALG)\n") == {"MD5"}


# --- a mention is not a use ----------------------------------------------------------

def test_sentences_and_comparisons_are_not_findings(tmp_path):
    go = ('package a\nimport "crypto/sha256"\nfunc f(n string) {\n'
          'log.Print("we do not support RSA or MD5 here")\nif n == "MD5" { panic("no") }\n}')
    assert _found(tmp_path, "a.go", go) == {"SHA-256"}
    java = ('import java.security.MessageDigest;\nclass A { void f(String n) {\n'
            'MessageDigest.getInstance("SHA-256");\n'
            'if (n.equals("MD5")) throw new X("MD5 not allowed"); } }')
    (tmp_path / "src" / "a.go").unlink()
    assert _found(tmp_path, "A.java", java) == {"SHA-256"}


def test_usedforsecurity_false_is_marked(tmp_path):
    r = _scan(tmp_path, "a.py", "import hashlib\nhashlib.md5(b'x', usedforsecurity=False)\n")
    md5 = next(c for c in build_cbom(r.findings, "t")["components"] if c["name"] == "MD5")
    assert {"name": "crypto:nonSecurityUse", "value": "true"} in md5["properties"]


def test_huge_string_literal_is_read_in_linear_time(tmp_path):
    # generated Go code (cert-manager's openapi file) kept 0.4.0 busy for minutes
    text = 'package a\nimport "crypto/sha256"\nvar s = "' + "a_b" * 120_000 + '"\n'
    assert "SHA-256" in _found(tmp_path, "a.go", text)


# --- languages read as text ----------------------------------------------------------

@pytest.mark.parametrize(("name", "text", "expected"), [
    ("a.kt", ('import java.security.KeyPairGenerator\n'
             'val k = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }'), {"RSA-2048"}),
    ("a.scala", 'import javax.crypto.Cipher\nval c = Cipher.getInstance("DES/ECB/PKCS5Padding")', {"DES"}),
    ("a.swift", ("import CryptoKit\nlet h = Insecure.MD5.hash(data: d)\n"
                "let k = Curve25519.Signing.PrivateKey()"), {"MD5", "Ed25519"}),
    ("a.rb", "require 'openssl'\nk = OpenSSL::PKey::RSA.new(2048)\n# MD5 was here", {"RSA-2048"}),
    ("a.sql", "SELECT digest(x, 'md5'); -- sha1 is gone", {"MD5"}),
    ("a.dart", "import 'package:crypto/crypto.dart';\nvar d = sha256.convert(b);", {"SHA-256"}),
    # no crypto API in sight, or only a class name
    ("b.kt", 'val label = "MD5"', set()),
    ("c.kt", "import java.security.KeyStore\nclass TLSRecord(val t: TLSRecordType)", set()),
])
def test_text_languages(tmp_path, name, text, expected):
    r = _scan(tmp_path, name, text)
    assert {f.algorithm.canonical for f in r.findings if f.algorithm} == expected
    assert all(f.confidence_level == "name-only" for f in r.findings)


# --- commands and settings -----------------------------------------------------------

@pytest.mark.parametrize(("name", "text", "expected"), [
    ("gen.sh", "openssl genrsa -out k.pem 1024", {"RSA-1024"}),
    ("gen.sh", "BITS=1024\nopenssl genrsa -out k.pem $BITS", {"RSA-1024"}),
    ("Dockerfile", "RUN apk add openssl && \\\n  openssl req -x509 -newkey rsa:3072 -sha1 -out c.pem",
     {"RSA-3072", "SHA-1"}),
    ("gen.sh", "openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048", {"RSA-2048"}),
    ("gen.sh", "openssl enc -aes-256-cbc -in a -out b", {"AES-256-CBC"}),
    ("gen.sh", "ssh-keygen -t ecdsa -b 384 -f id", {"ECDSA", "EC-P384"}),
    ("Makefile", "key:\n\tkeytool -genkeypair -keyalg RSA -keysize 1024 -sigalg SHA1withRSA", {"RSA-1024", "SHA-1"}),
    (".gitlab-ci.yml", "job:\n  script:\n    - md5sum app.zip", {"MD5"}),
    ("gen.sh", "echo please use openssl with aes", set()),
])
def test_command_lines(tmp_path, name, text, expected):
    assert _found(tmp_path, name, text) == expected


def test_command_is_reported_on_its_own_line(tmp_path):
    r = _scan(tmp_path, "Dockerfile", "FROM x\nRUN set -e && \\\n  a && \\\n  openssl genrsa 2048\n")
    assert [f.location.line for f in r.findings] == [4]


@pytest.mark.parametrize(("name", "text", "expected"), [
    ("application.properties", "server.ssl.enabled-protocols=TLSv1.1,TLSv1.2", {"TLS1.1", "TLS1.2"}),
    ("application.yml", "jwt:\n  algorithm: RS256", {"RSA", "SHA-256"}),
    ("ingress.yaml", 'a:\n  nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1 TLSv1.2"', {"TLS1.0", "TLS1.2"}),
    ("traefik.yml", "minVersion: VersionTLS10\ncipherSuites:\n  - TLS_RSA_WITH_3DES_EDE_CBC_SHA",
     {"TLS1.0", "RSA", "3DES", "SHA-1"}),
    ("cert.yaml", "spec: { privateKey: { algorithm: RSA, size: 2048 } }", {"RSA-2048"}),
    ("cert.yaml", "privateKey:\n  size: 1024\n  algorithm: RSA", {"RSA-1024"}),
    ("main.tf", 'algorithm = "RSA"\nrsa_bits = 1024', {"RSA-1024"}),
    ("main.tf", 'customer_master_key_spec = "RSA_3072"', {"RSA-3072"}),
    ("main.tf", 'ssl_policy = "ELBSecurityPolicy-2016-08"', {"TLS1.0", "TLS1.1", "TLS1.2"}),
    ("main.tf", 'ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"',
     {"TLS1.2", "TLS1.3", "X25519MLKEM768"}),
    ("main.tf", 'minimum_protocol_version = "TLSv1.2_2021"', {"TLS1.2"}),
    ("main.cf", "smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1", {"TLS1.1", "TLS1.2", "TLS1.3"}),
    ("main.cf", "smtpd_tls_protocols = >=TLSv1.2", {"TLS1.2", "TLS1.3"}),
    ("a.ovpn", "cipher BF-CBC\nauth SHA1\ntls-version-min 1.0", {"Blowfish", "SHA-1", "TLS1.0"}),
    ("ipsec.conf", "conn a\n  ike=aes256-sha256-modp1024!", {"AES", "SHA-256", "DH-1024"}),
    ("wg0.conf", "[Interface]\nPrivateKey = x", {"X25519", "ChaCha20-Poly1305", "BLAKE2s"}),
    ("Caddyfile", "a.example {\n tls {\n  protocols tls1.2 tls1.3\n  curves x25519\n }\n}",
     {"TLS1.2", "TLS1.3", "X25519"}),
    ("java.security", "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, \\\n  RC4", {"TLS1.1"}),
    ("web.conf", "SSLProtocol all -SSLv3 -TLSv1", {"TLS1.1", "TLS1.2", "TLS1.3"}),
    ("web.conf", "SSLCipherSuite HIGH:!aNULL:!MD5:!kRSA", {"AES", "SHA-1"}),
    ("web.conf", "ssl_ciphers AES128-GCM-SHA256;", {"RSA", "AES-128-GCM", "SHA-256"}),
    # ordinary files stay silent, and a removed cipher is not in use
    ("app.yaml", "algorithm: round-robin\nsize: 2048\nprotocols: [h2, http1.1]", set()),
    ("notes.yaml", "text: |\n  ciphers like RC4 and MD5 are bad", set()),
    ("web.conf", "ssl_ciphers !RC4:!MD5;", set()),
])
def test_settings(tmp_path, name, text, expected):
    assert _found(tmp_path, name, text) == expected


def test_key_use_from_a_cipher_suite(tmp_path):
    def role(suite):
        r = _scan(tmp_path, "web.conf", f"ssl_ciphers {suite};")
        from shorsight.governance.inventory import crypto_assets
        return next(a["role"] for a in crypto_assets(build_cbom(r.findings, "t")) if a["name"] == "RSA")
    assert role("ECDHE-RSA-AES128-GCM-SHA256") == "signature"
    assert role("AES128-GCM-SHA256") == "confidentiality"


# --- coverage ------------------------------------------------------------------------

def test_coverage_names_what_was_not_read(tmp_path, capsys):
    root = tmp_path / "app"
    (root / "tests").mkdir(parents=True)
    for name in ("a.py", "b.kt", "Main.hs", "Lib.hs", "x.jar", "tests/C.hs", "README.md"):
        (root / name).write_text("", encoding="utf-8")
    out = tmp_path / "c.json"
    assert main(["scan", str(root), "-o", str(out), "--validate"]) == 0
    entry, = coverage(json.loads(out.read_text("utf-8")))
    assert entry == {"source": "app", "parsed": {"python": 1}, "heuristic": {"kotlin": 1},
                     "skipped": {"Haskell": 2, "compiled Java or Android": 1}}
    err = capsys.readouterr().err
    assert "NOT read" in err and "Haskell 2" in err


# --- diff ----------------------------------------------------------------------------

def _cbom(tmp_path, name, text):
    path = tmp_path / name
    (path / "app").mkdir(parents=True)
    (path / "app" / "a.py").write_text(text, encoding="utf-8")
    r = scan_target(str(path / "app"))
    doc = build_cbom(r.findings, "app", sources=r.sources)
    (tmp_path / f"{name}.json").write_text(json.dumps(doc), encoding="utf-8")
    return doc


def test_diff_shows_progress_and_new_risk(tmp_path, capsys):
    old = _cbom(tmp_path, "old", "import hashlib\nhashlib.md5(b'')\nhashlib.md5(b'')\nhashlib.sha256(b'')\n")
    new = _cbom(tmp_path, "new", "import hashlib\nhashlib.md5(b'')\nhashlib.sha256(b'')\nhashlib.sha512(b'')\n")
    res = compare(old, new, default_config())
    assert (res["before"]["brokenPlaces"], res["after"]["brokenPlaces"]) == (2, 1)
    assert {e["component"]: e["change"] for e in res["entries"]} == {"MD5": "changed", "SHA-512": "added"}
    assert res["worse"] is False and res["notes"] == []
    a, b = str(tmp_path / "old.json"), str(tmp_path / "new.json")
    assert main(["diff", a, b, "--fail-on-new"]) == 0
    assert "2 -> 1 (-1)" in capsys.readouterr().out
    assert main(["diff", b, a, "--fail-on-new"]) == 1            # one more MD5 is a new risk
    assert main(["diff", a, a, "--json"]) == 0


def test_diff_says_when_the_scanner_changed(tmp_path):
    old = _cbom(tmp_path, "old", "import hashlib\nhashlib.md5(b'')\n")
    new = json.loads(json.dumps(old))
    new["metadata"]["tools"]["components"][0]["version"] = "9.9.9"
    assert "ShorSight version differs" in compare(old, new, default_config())["notes"][0]


# --- merge and network suites --------------------------------------------------------

def test_merge_keeps_both_uses_and_drops_one_sided_verdicts(tmp_path):
    from shorsight.cbom.merge import merge_cboms
    from shorsight.governance.inventory import crypto_assets

    def doc(label, suite, py):
        root = tmp_path / label
        root.mkdir()
        (root / "web.conf").write_text(f"ssl_ciphers {suite};", encoding="utf-8")
        (root / "a.py").write_text(f"import hashlib\nhashlib.md5(b''{py})\n", encoding="utf-8")
        r = scan_target(str(root))
        return build_cbom(r.findings, label, sources=r.sources)

    a = doc("a", "ECDHE-RSA-AES128-GCM-SHA256", ", usedforsecurity=False")
    b = doc("b", "AES128-GCM-SHA256", "")
    before = json.dumps([a, b])
    for order in ([a, b], [b, a]):
        assets = {x["name"]: x for x in crypto_assets(merge_cboms(order))}
        assert assets["RSA"]["roles"] == {"a": "signature", "b": "confidentiality"}
        assert assets["RSA"]["primitive"] == "pke"
        assert assets["MD5"]["nonSecurity"] is False
    assert json.dumps([a, b]) == before


@pytest.mark.parametrize(("suites", "role"), [
    (["ECDHE-RSA-AES128-GCM-SHA256"], "signature"),
    (["AES128-GCM-SHA256"], "confidentiality"),
    (["ECDHE-RSA-AES128-GCM-SHA256", "AES128-GCM-SHA256"], "confidentiality"),
])
def test_role_of_rsa_at_an_endpoint(suites, role):
    from shorsight.governance.inventory import crypto_assets
    from shorsight.knowledge.base import default_knowledge_base
    from shorsight.network.tls_scan import parse_testssl_json
    rows = [{"id": f"cipher_x{i}", "ip": "h", "port": "443", "finding": f"xc0 {s}"}
            for i, s in enumerate(suites)]
    found = parse_testssl_json(json.dumps(rows), default_knowledge_base())
    asset = next(x for x in crypto_assets(build_cbom(found, "h")) if x["name"] == "RSA")
    assert asset["role"] == role
