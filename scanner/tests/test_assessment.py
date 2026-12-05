"""Tests for the M4 assessment layer (CWE offline + CVE via injected provider)."""
from typing import ClassVar

from shorsight.assessment import assess
from shorsight.assessment.cve import CveInfo, OsvCveProvider
from shorsight.assessment.manifests import _parse_requirements
from shorsight.cbom import build_cbom
from shorsight.detectors import PythonDetector
from shorsight.knowledge.base import default_knowledge_base
from shorsight.scanner import ScanResult


class _FakeProvider:
    """Deterministic offline stand-in for the NVD provider."""
    notes: ClassVar[list] = []

    def find_cves(self, product, version, ecosystem="pypi"):
        if product == "cryptography" and ecosystem == "pypi":
            return [CveInfo(id="CVE-2023-0001", description="demo", severity="high",
                            score=7.5, vector="CVSS:3.1/AV:N", cwes=["CWE-327"])]
        if product == "crypto-js" and ecosystem == "npm":
            return [CveInfo(id="CVE-2023-NPM1", description="cryptojs demo",
                            severity="critical", score=9.1, cwes=["CWE-327"], source="OSV")]
        return []


def _result(src: str, versions=None) -> ScanResult:
    kb = default_knowledge_base()
    r = ScanResult(target_name="t", versions=versions or {})
    r.findings = PythonDetector(kb).scan("t.py", src)
    return r


def test_cvss_base_score_from_vector():
    from shorsight.assessment import cvss
    # CVE-2023-50782 vector -> 7.5 / high
    score = cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
    assert score == 7.5
    assert cvss.severity_for(score) == "high"
    assert cvss.base_score("not-a-vector") is None


def test_requirements_version_parsing():
    out: dict = {}
    _parse_requirements("cryptography==42.0.1\nPyNaCl>=1.5.0  # comment\n-r base.txt\n", out)
    assert out["cryptography"] == "42.0.1"
    assert out["pynacl"] == "1.5.0"


def test_pyproject_poetry_string_table_and_list_specs():
    # a Poetry dependency may be a string, a table, or a *list* of tables
    # (multiple-constraints dependency, as certbot uses) — none may crash.
    from shorsight.assessment.manifests import _parse_pyproject
    toml = (
        "[tool.poetry.dependencies]\n"
        'python = "^3.8"\n'
        'cryptography = "42.0.1"\n'
        'requests = {version = ">=2.0", optional = true}\n'
        'acme = [{version = "2.0", python = ">=3.9"}, {version = "1.0", python = "<3.9"}]\n'
    )
    out: dict = {}
    _parse_pyproject(toml, out)
    assert out["cryptography"] == "42.0.1"
    assert out["requests"] == "2.0"
    assert out["acme"] == "2.0"          # first constraint of the list
    assert "python" not in out


def test_cwe_resolved_for_md5():
    r = _result("import hashlib\nhashlib.md5(b'x')\n")
    a = assess(r, online=False)
    assert "CWE-327" in a.cwe_details
    assert a.cwe_details["CWE-327"].name
    assert a.cwe_details["CWE-327"].mitigation


def test_cve_lookup_with_injected_provider():
    src = ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
           "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    r = _result(src, versions={"pypi": {"cryptography": "41.0.0"}})
    a = assess(r, online=True, provider=_FakeProvider())
    cves = a.all_cves()
    assert any(c.id == "CVE-2023-0001" for c in cves)
    assert a.worst_severity() == "high"


def test_osv_uses_provided_score_else_computes():
    provided = {"vulns": [{"id": "CVE-A",
                "severity": [{"type": "CVSS_V3", "score": "9.8"}]}]}
    only_vector = {"vulns": [{"id": "CVE-B", "severity": [{"type": "CVSS_V3",
                   "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]}]}
    a = OsvCveProvider._parse(provided)[0]
    b = OsvCveProvider._parse(only_vector)[0]
    assert a.score == 9.8 and a.severity == "critical" and a.vector == ""
    assert b.score == 7.5 and b.vector.startswith("CVSS")   # computed from the vector


def test_osv_parse_prefers_cve_alias_and_severity():
    raw = {"vulns": [{
        "id": "GHSA-xxxx-yyyy-zzzz",
        "aliases": ["CVE-2024-12345"],
        "summary": "demo vuln",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L"}],
        "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-327"]},
    }]}
    cves = OsvCveProvider._parse(raw)
    assert cves[0].id == "CVE-2024-12345"        # CVE alias preferred over GHSA id
    assert cves[0].severity == "high"
    assert cves[0].source == "OSV"
    assert cves[0].url == "https://osv.dev/vulnerability/CVE-2024-12345"
    assert "CWE-327" in cves[0].cwes


def test_npm_cve_lookup_for_js_library():
    import pytest
    pytest.importorskip("tree_sitter")
    pytest.importorskip("tree_sitter_javascript")
    from shorsight.detectors.javascript import JavaScriptDetector

    kb = default_knowledge_base()
    r = ScanResult(target_name="t", versions={"npm": {"crypto-js": "3.1.9"}})
    r.findings = JavaScriptDetector(kb).scan(
        "t.js", "const C = require('crypto-js');\nC.MD5('x');\n")
    a = assess(r, online=True, provider=_FakeProvider())

    assert any(c.id == "CVE-2023-NPM1" for c in a.all_cves())
    cj = next(la for la in a.libraries if la.library == "crypto-js")
    assert cj.ecosystem == "npm" and cj.version == "3.1.9"


def test_cbom_emits_vulnerabilities_and_weakness():
    src = ("import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n"
           "hashlib.md5(b'x')\n"
           "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    r = _result(src, versions={"pypi": {"cryptography": "41.0.0"}})
    a = assess(r, online=True, provider=_FakeProvider())
    cbom = build_cbom(r.findings, "t", assessment=a)

    assert "vulnerabilities" in cbom
    vuln = cbom["vulnerabilities"][0]
    assert vuln["id"] == "CVE-2023-0001"
    assert vuln["affects"] and vuln["affects"][0]["ref"].startswith("lib/")
    assert 327 in vuln.get("cwes", [])

    md5 = next(c for c in cbom["components"] if c["name"] == "MD5")
    weaknesses = [p["value"] for p in md5["properties"] if p["name"] == "crypto:weakness"]
    assert any("CWE-327" in w for w in weaknesses)


# ---- lockfile resolution + direct/transitive + affected labeling --------
def test_extract_dependencies_lockfiles_and_directness(tmp_path):
    from shorsight.assessment.manifests import extract_dependencies
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies = ["cryptography>=40"]\n')
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "cryptography"\nversion = "42.0.5"\n\n'
        '[[package]]\nname = "cffi"\nversion = "1.16.0"\n')
    (tmp_path / "package.json").write_text('{"dependencies":{"jose":"^5.0.0"}}')
    (tmp_path / "yarn.lock").write_text('jose@^5.0.0:\n  version "5.2.3"\n\nbuffer@^6:\n  version "6.0.3"\n')
    (tmp_path / "go.mod").write_text(
        'module x\nrequire (\n\tgolang.org/x/crypto v0.21.0\n\tgithub.com/a/b v1.2.3 // indirect\n)\n')
    deps = extract_dependencies(str(tmp_path))
    assert deps["pypi"]["cryptography"].version == "42.0.5"      # lockfile exact wins over >=40
    assert deps["pypi"]["cryptography"].direct and deps["pypi"]["cryptography"].exact
    assert deps["pypi"]["cffi"].exact and not deps["pypi"]["cffi"].direct   # transitive
    assert deps["npm"]["jose"].version == "5.2.3" and deps["npm"]["jose"].direct
    assert not deps["npm"]["buffer"].direct
    assert deps["go"]["golang.org/x/crypto"].direct
    assert not deps["go"]["github.com/a/b"].direct              # // indirect


def test_affected_labeling_exact_vs_unpinned():
    from shorsight.assessment.manifests import Dep
    from shorsight.model import AssetType, Finding, Location

    def make(dep):
        r = ScanResult(target_name="t")
        r.findings = [Finding(raw="x", asset_type=AssetType.LIBRARY, algorithm=None,
                              library="pyca/cryptography", evidence="",
                              location=Location(file="a.py", line=1))]
        r.dependencies = {"pypi": {"cryptography": dep}}
        return r

    class _P:
        def find_cves(self, product, version, eco):
            return [CveInfo(id="CVE-1", description="x", severity="high", score=7.5)] if version == "42.0.5" else []

    a = assess(make(Dep("42.0.5", direct=True, exact=True)), online=True, provider=_P())
    assert a.libraries[0].affected == "affected" and a.libraries[0].version_precise
    a = assess(make(Dep("99.9", direct=False, exact=True)), online=True, provider=_P())
    assert a.libraries[0].affected == "unaffected" and not a.libraries[0].direct
    a = assess(make(Dep("40", direct=True, exact=False)), online=True, provider=_P())
    assert a.libraries[0].affected == "unknown" and not a.libraries[0].cves   # range not queried


def _osv_with_cache(tmp_path, monkeypatch, live, max_age=None):
    """An OSV provider whose network call is replaced by `live` (a callable or exception)."""
    import json as _json
    import urllib.request

    class _Resp:
        def __init__(self, body): self.body = body
        def read(self): return _json.dumps(self.body).encode()
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def fake_urlopen(req, timeout=0):
        if isinstance(live, Exception):
            raise live
        return _Resp(live())
    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    return OsvCveProvider(cache_dir=str(tmp_path), max_age=max_age)


def test_cve_cache_expires_so_new_advisories_appear(tmp_path, monkeypatch):
    """A cache that never expired kept the first answer forever — a CVE published later
    against the same library version never showed up. Entries now age out."""
    import os
    import time
    feed = {"vulns": []}
    p = _osv_with_cache(tmp_path, monkeypatch, lambda: feed, max_age=3600)
    assert p.find_cves("lib", "1.0") == []
    feed = {"vulns": [{"id": "GHSA-new", "aliases": ["CVE-2026-0001"]}]}
    assert p.find_cves("lib", "1.0") == []                  # still fresh -> cached answer
    for f in os.listdir(tmp_path):                         # age the entry past max_age
        old = time.time() - 7200
        os.utime(tmp_path / f, (old, old))
    assert [c.id for c in p.find_cves("lib", "1.0")] == ["CVE-2026-0001"]


def test_cve_cache_refresh_and_stale_fallback_when_offline(tmp_path, monkeypatch):
    import urllib.error
    feed = {"vulns": [{"id": "GHSA-x", "aliases": ["CVE-2026-0002"]}]}
    _osv_with_cache(tmp_path, monkeypatch, lambda: feed).find_cves("lib", "1.0")
    # max_age=0 (--refresh-cves): always refetch; offline -> the expired entry is the fallback
    off = _osv_with_cache(tmp_path, monkeypatch, urllib.error.URLError("down"), max_age=0)
    assert [c.id for c in off.find_cves("lib", "1.0")] == ["CVE-2026-0002"]
    assert "expired cache entry" in off.notes[0]
