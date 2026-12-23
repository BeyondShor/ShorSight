"""AES in ECB mode must never look like plain AES, whatever the language calls it."""
import pytest
from shorsight.cbom import build_cbom
from shorsight.governance import default_config
from shorsight.governance.compliance import check
from shorsight.knowledge.base import default_knowledge_base

PYCA = ("from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n")


def _scan(detector, path, src):
    return {f.algorithm.canonical for f in detector(default_knowledge_base()).scan(path, src)
            if f.algorithm}


def _python(src):
    from shorsight.detectors.python_ast import PythonDetector
    return _scan(PythonDetector, "m.py", src)


@pytest.mark.parametrize("src, expected", [
    (PYCA + "Cipher(algorithms.AES(k), modes.ECB())\n", "AES-ECB"),
    (PYCA + "Cipher(algorithm=algorithms.AES256(k), mode=modes.ECB())\n", "AES-256-ECB"),
    (PYCA + "m = modes.ECB()\nCipher(algorithms.AES(k), m)\n", "AES-ECB"),
    ("from cryptography.hazmat.primitives.ciphers import Cipher, algorithms\n" + (
        "from cryptography.hazmat.primitives.ciphers.modes import ECB\n"
        "Cipher(algorithms.AES(k), ECB())\n"), "AES-ECB"),
    ("from Crypto.Cipher import AES\nAES.new(k, AES.MODE_ECB)\n", "AES-ECB"),
    ("from Cryptodome.Cipher import AES\nAES.new(k, mode=AES.MODE_ECB)\n", "AES-ECB"),
    ("from Crypto.Cipher import AES\nAES.new(k, 1)\n", "AES-ECB"),
])
def test_python_ecb(src, expected):
    assert expected in _python(src)


@pytest.mark.parametrize("src", [
    PYCA + "Cipher(algorithms.AES(k), modes.GCM(iv))\n",
    PYCA + "Cipher(algorithms.AES(k), modes.CBC(iv))\nCipher(algorithms.TripleDES(k), modes.ECB())\n",
    "from Crypto.Cipher import AES\nAES.new(k, AES.MODE_GCM)\n",
    "from Crypto.Cipher import AES, DES3\nAES.new(k, 2, iv)\nDES3.new(k, DES3.MODE_ECB)\n",
])
def test_python_other_modes_are_not_ecb(src):
    found = _python(src)
    assert "AES" in found and not {c for c in found if c.endswith("ECB")}


def test_bsi_check_rejects_ecb_of_any_key_size():
    # the false all-clear this file is about: AES in ECB mode passed as plain AES
    from shorsight.detectors.python_ast import PythonDetector
    for cipher in ("AES", "AES128", "AES256"):
        found = PythonDetector(default_knowledge_base()).scan(
            "m.py", PYCA + f"Cipher(algorithms.{cipher}(k), modes.ECB())\n")
        result = check(build_cbom(found, "app"), default_config("tr-02102").policy)
        assert [v.component.endswith("-ECB") for v in result.violations] == [True], cipher


def test_ecb_in_other_languages():
    pytest.importorskip("tree_sitter")
    from shorsight.detectors.c import CDetector
    from shorsight.detectors.csharp import CSharpDetector
    from shorsight.detectors.javascript import JavaScriptDetector
    from shorsight.detectors.php import PhpDetector
    from shorsight.detectors.rust import RustDetector
    net = "using System.Security.Cryptography;\nclass A { void F() { var a = Aes.Create(); %s } }\n"
    js = "const C = require('crypto-js');\nC.%s.encrypt(m, k, { mode: C.mode.%s });\n"
    rust = "use aes::Aes128;\ntype E = %s;\n"
    assert "AES-256-ECB" in _scan(CDetector, "a.c", "#include <openssl/evp.h>\n"
                                  "void f(){ g(EVP_aes_256_ecb()); }\n")
    assert "AES-ECB" in _scan(CSharpDetector, "a.cs", net % "a.Mode = CipherMode.ECB;")
    assert "AES-ECB" in _scan(CSharpDetector, "a.cs", net % "a.EncryptEcb(d, PaddingMode.PKCS7);")
    assert "AES-ECB" not in _scan(CSharpDetector, "a.cs", net % "a.Mode = CipherMode.CBC;")
    assert "AES-ECB" not in _scan(CSharpDetector, "a.cs", net % "if (a.Mode == CipherMode.ECB) throw x;")
    assert "AES-ECB" in _scan(JavaScriptDetector, "a.js", js % ("AES", "ECB"))
    assert "AES-ECB" not in _scan(JavaScriptDetector, "a.js", js % ("AES", "CTR"))
    assert "AES-ECB" not in _scan(JavaScriptDetector, "a.js", js % ("TripleDES", "ECB"))
    assert "AES-128-ECB" in _scan(RustDetector, "a.rs", rust % "ecb::Encryptor<aes::Aes128>")
    assert "AES-128-ECB" in _scan(RustDetector, "a.rs", rust % "Ecb<Aes128, Pkcs7>")
    assert "AES-128-ECB" not in _scan(RustDetector, "a.rs", rust % "cbc::Encryptor<aes::Aes128>")
    for quote in "'\"":
        assert "AES-256-ECB" in _scan(PhpDetector, "a.php",
                                      f"<?php\nopenssl_encrypt($d, {quote}aes-256-ecb{quote}, $k);\n")


def test_php_double_quotes():
    pytest.importorskip("tree_sitter_php")
    from shorsight.detectors.php import PhpDetector
    assert _scan(PhpDetector, "a.php", '<?php\nhash("md5", $d);\n') == {"MD5"}
    assert "MD5" not in _scan(PhpDetector, "a.php", '<?php\nhash("md5$x", $d);\n')
