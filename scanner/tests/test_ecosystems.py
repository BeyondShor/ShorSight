"""Tests for package identity resolution across all nine language ecosystems.

The CVE match is only as good as the mapping from a detected library's *display name*
("Bouncy Castle") to its *package identity* (maven:org.bouncycastle:bcprov-jdk18on). This
used to exist for Python and JavaScript only, so seven languages silently never reached a
CVE query even though their versions were being parsed out of pom.xml / Cargo.lock / ….
"""
from typing import ClassVar

import pytest
from shorsight.assessment import assess
from shorsight.assessment.engine import (
    OSV_ECOSYSTEMS,
    _package_identity,
    _pick_package,
    _resolve_library,
)
from shorsight.assessment.manifests import Dep, dep_key, extract_dependencies
from shorsight.cbom.builder import _purl
from shorsight.knowledge.base import default_knowledge_base
from shorsight.model import AssetType, Finding, Location


class _Spy:
    """Records every CVE query so a test can assert one was actually issued."""

    def __init__(self):
        self.calls = []

    def find_cves(self, product, version, ecosystem="pypi"):
        self.calls.append((ecosystem, product, version))
        return []


def _result(library: str, deps: dict | None = None):
    class R:
        findings: ClassVar[list] = [Finding(raw="x", asset_type=AssetType.ALGORITHM,
                            location=Location(file="f", line=1), evidence="e", library=library)]
        dependencies: ClassVar[dict] = deps or {}
        versions: ClassVar[dict] = {eco: {n: d.version for n, d in pkgs.items() if d.version}
                    for eco, pkgs in (deps or {}).items()}
    return R()


# --- knowledge-base integrity ---------------------------------------------------------

def test_every_language_catalog_has_package_meta():
    kb = default_knowledge_base()
    for lang in kb.languages():
        assert kb.language(lang).get("package_meta"), f"{lang} has no package_meta"


def test_package_meta_entries_are_well_formed():
    """Every entry resolves to a usable identity: a purl-able package or at least a CPE."""
    kb = default_knowledge_base()
    for lang in kb.languages():
        for display, meta in kb.language(lang)["package_meta"].items():
            ecosystem, packages, cpe = _package_identity(meta)
            assert packages or cpe, f"{lang}/{display} resolves to nothing"
            if packages:
                assert ecosystem, f"{lang}/{display} has packages but no ecosystem"
                assert _purl(ecosystem, packages[0], "1.0"), \
                    f"{lang}/{display}: {ecosystem} has no purl type"


def test_declared_ecosystems_are_extractable_and_answerable():
    """Every declared ecosystem must be readable from a manifest and answerable by a
    backend — the PURL one (OSV) or, failing that, the CPE one (NVD)."""
    kb = default_knowledge_base()
    from shorsight.assessment import manifests
    for lang in kb.languages():
        for display, meta in kb.language(lang)["package_meta"].items():
            ecosystem, packages, cpe = _package_identity(meta)
            if not packages:
                continue
            assert ecosystem in manifests._ECOSYSTEMS, f"{display}: no manifest parser for {ecosystem}"
            assert ecosystem in OSV_ECOSYSTEMS or cpe, \
                f"{display}: {ecosystem} is not OSV-queryable and has no CPE to fall back to"


# --- resolution ------------------------------------------------------------------------

@pytest.mark.parametrize("library,ecosystem,package", [
    ("pyca/cryptography", "pypi", "cryptography"),
    ("crypto-js", "npm", "crypto-js"),
    ("Bouncy Castle", "maven", "org.bouncycastle:bcprov-jdk18on"),
    ("golang.org/x/crypto", "go", "golang.org/x/crypto"),
    ("RustCrypto: sha2", "cargo", "sha2"),
    ("Bouncy Castle (C#)", "nuget", "BouncyCastle.Cryptography"),
    ("phpseclib", "packagist", "phpseclib/phpseclib"),
])
def test_library_resolves_to_its_package_identity(library, ecosystem, package):
    eco, packages, _cpe = _resolve_library(default_knowledge_base(), library)
    assert eco == ecosystem
    assert packages[0] == package


def test_c_library_resolves_to_conan_plus_cpe():
    """C/C++ crypto ships via Conan/vcpkg (or vendored), and its advisories are CPE-based."""
    eco, packages, cpe = _resolve_library(default_knowledge_base(), "OpenSSL")
    assert (eco, packages, cpe) == ("conan", ["openssl"], "openssl")


def test_ambiguous_display_name_is_decided_by_the_project():
    """`bcrypt` exists on PyPI and npm — the declared dependencies break the tie."""
    kb = default_knowledge_base()
    npm = {"npm": {"bcrypt": Dep("5.1.1", direct=True, exact=True)}}
    pypi = {"pypi": {"bcrypt": Dep("4.1.2", direct=True, exact=True)}}
    assert _resolve_library(kb, "bcrypt", npm)[0] == "npm"
    assert _resolve_library(kb, "bcrypt", pypi)[0] == "pypi"


def test_candidate_package_is_the_one_the_project_declares():
    """Bouncy Castle ships as several artifacts; pick the declared one, not the first."""
    deps = {"maven": {"org.bouncycastle:bcprov-jdk15on": Dep("1.70", exact=True)}}
    assert _pick_package("maven", ["org.bouncycastle:bcprov-jdk18on",
                                   "org.bouncycastle:bcprov-jdk15on"], deps) \
        == "org.bouncycastle:bcprov-jdk15on"


def test_unknown_library_resolves_to_nothing():
    assert _resolve_library(default_knowledge_base(), "TotallyMadeUpLib") == ("", [], "")


# --- the query actually goes out --------------------------------------------------------

@pytest.mark.parametrize("library,ecosystem,package", [
    ("Bouncy Castle", "maven", "org.bouncycastle:bcprov-jdk18on"),
    ("golang.org/x/crypto", "go", "golang.org/x/crypto"),
    ("RustCrypto: sha2", "cargo", "sha2"),
    ("Bouncy Castle (C#)", "nuget", "BouncyCastle.Cryptography"),
    ("phpseclib", "packagist", "phpseclib/phpseclib"),
])
def test_cve_query_is_issued_for_every_ecosystem(library, ecosystem, package):
    spy = _Spy()
    assess(_result(library), online=True, provider=spy)
    assert spy.calls == [(ecosystem, package, None)]


def test_lockfile_version_is_passed_and_marks_the_library_precise():
    deps = {"cargo": {"sha2": Dep("0.10.8", direct=True, exact=True)}}
    spy = _Spy()
    a = assess(_result("RustCrypto: sha2", deps), online=True, provider=spy)
    assert spy.calls == [("cargo", "sha2", "0.10.8")]
    assert a.libraries[0].version_precise and a.libraries[0].affected == "unaffected"


def test_manifest_range_stays_unpinned_and_unknown():
    """A pom.xml range must not be asserted to the CVE backend (A7)."""
    deps = {"maven": {"org.bouncycastle:bcprov-jdk18on": Dep("1.77", direct=True, exact=False)}}
    spy = _Spy()
    a = assess(_result("Bouncy Castle", deps), online=True, provider=spy)
    assert spy.calls == [("maven", "org.bouncycastle:bcprov-jdk18on", None)]
    assert not a.libraries[0].version_precise and a.libraries[0].affected == "unknown"


def test_c_library_routes_to_the_cpe_backend():
    """OSV has no Conan ecosystem, so a C library must not be silently skipped: it falls
    back to the CPE backend for that library alone, even under the default OSV source."""
    purl, cpe = _Spy(), _Spy()
    a = assess(_result("OpenSSL"), online=True, provider=purl, cpe_provider=cpe)
    assert purl.calls == []                                 # OSV cannot answer for Conan
    assert cpe.calls == [("conan", "openssl", None)]        # …so the CPE backend does
    assert a.libraries[0].cpe_product == "openssl"


def test_c_library_version_from_a_vendored_header_is_exact(tmp_path):
    """A vendored library states its own version — that is the compiled-in one."""
    inc = tmp_path / "third_party" / "openssl" / "include" / "openssl"
    inc.mkdir(parents=True)
    (inc / "opensslv.h").write_text('# define OPENSSL_VERSION_STR "3.0.8"\n')
    dep = extract_dependencies(str(tmp_path))["conan"]["openssl"]
    assert (dep.version, dep.exact) == ("3.0.8", True)


def test_conan_and_vcpkg_versions(tmp_path):
    (tmp_path / "conanfile.txt").write_text("[requires]\nopenssl/3.0.8\nlibsodium/1.0.18\n")
    deps = extract_dependencies(str(tmp_path))["conan"]
    assert deps["openssl"].version == "3.0.8" and not deps["openssl"].exact
    assert deps["libsodium"].version == "1.0.18"

    (tmp_path / "conanfile.txt").unlink()
    (tmp_path / "vcpkg.json").write_text(
        '{"name":"app","version":"9.9","dependencies":[{"name":"openssl","version>=":"3.0.8"}]}')
    deps = extract_dependencies(str(tmp_path))["conan"]
    assert deps["openssl"].version == "3.0.8"
    assert "app" not in deps          # the manifest's own name/version is the project, not a dep


def test_c_library_with_an_exact_version_is_queried_with_it(tmp_path):
    deps = {"conan": {"openssl": Dep("3.0.0", direct=True, exact=True)}}
    cpe = _Spy()
    a = assess(_result("OpenSSL", deps), online=True, cpe_provider=cpe)
    assert cpe.calls == [("conan", "openssl", "3.0.0")]
    assert a.libraries[0].version_precise
    assert _purl("conan", "openssl", "3.0.0") == "pkg:conan/openssl@3.0.0"


def test_offline_never_reaches_a_backend():
    a = assess(_result("OpenSSL"), online=False)
    assert a.libraries[0].cves == [] and a.libraries[0].affected == "unknown"


# --- manifests: the two new ecosystems ---------------------------------------------------

def test_nuget_csproj_and_lockfile(tmp_path):
    (tmp_path / "app.csproj").write_text(
        '<Project><ItemGroup>'
        '<PackageReference Include="BouncyCastle.Cryptography" Version="2.2.1" />'
        '</ItemGroup></Project>')
    (tmp_path / "packages.lock.json").write_text(
        '{"version":1,"dependencies":{"net8.0":{'
        '"BouncyCastle.Cryptography":{"type":"Direct","resolved":"2.2.1"},'
        '"Transitive.Dep":{"type":"Transitive","resolved":"1.0.0"}}}}')
    deps = extract_dependencies(str(tmp_path))["nuget"]
    assert deps["bouncycastle.cryptography"].version == "2.2.1"
    assert deps["bouncycastle.cryptography"].exact and deps["bouncycastle.cryptography"].direct
    assert deps["transitive.dep"].exact and not deps["transitive.dep"].direct


def test_packagist_composer_json_and_lock(tmp_path):
    (tmp_path / "composer.json").write_text(
        '{"require":{"php":">=8.1","phpseclib/phpseclib":"^3.0"}}')
    (tmp_path / "composer.lock").write_text(
        '{"packages":[{"name":"phpseclib/phpseclib","version":"v3.0.35"}]}')
    deps = extract_dependencies(str(tmp_path))["packagist"]
    assert deps["phpseclib/phpseclib"].version == "3.0.35"   # lockfile wins, `v` stripped
    assert deps["phpseclib/phpseclib"].exact
    assert "php" not in deps                                  # platform requirement skipped


def test_dep_key_normalisation():
    assert dep_key("pypi", "PyNaCl") == "pynacl"              # PEP 503 folds - _ .
    assert dep_key("nuget", "BCrypt.Net-Next") == "bcrypt.net-next"
    assert dep_key("maven", "org.bouncycastle:BCprov") == "org.bouncycastle:bcprov"


# --- purl ---------------------------------------------------------------------------------

@pytest.mark.parametrize("ecosystem,package,expected", [
    ("pypi", "cryptography", "pkg:pypi/cryptography@1.0"),
    ("npm", "crypto-js", "pkg:npm/crypto-js@1.0"),
    ("go", "golang.org/x/crypto", "pkg:golang/golang.org/x/crypto@1.0"),
    ("maven", "org.bouncycastle:bcprov-jdk18on", "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.0"),
    ("cargo", "sha2", "pkg:cargo/sha2@1.0"),
    ("nuget", "BouncyCastle.Cryptography", "pkg:nuget/BouncyCastle.Cryptography@1.0"),
    ("packagist", "phpseclib/phpseclib", "pkg:composer/phpseclib/phpseclib@1.0"),
    ("conan", "openssl", "pkg:conan/openssl@1.0"),
    ("", "nothing", ""),
])
def test_purl_uses_the_spec_type(ecosystem, package, expected):
    assert _purl(ecosystem, package, "1.0") == expected
