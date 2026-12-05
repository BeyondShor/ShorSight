"""Combine findings + knowledge base + CVE provider into an `Assessment`."""
from __future__ import annotations

from dataclasses import dataclass, field

from ..knowledge.base import KnowledgeBase, default_knowledge_base
from .cve import CveInfo, CveProvider, NullCveProvider, NvdCveProvider, OsvCveProvider
from .manifests import dep_key

# severity ordering for the overall verdict
_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "none": 1, "unknown": 0}

# ecosystems the PURL backend (OSV) can answer for; everything else routes to CPE/NVD
OSV_ECOSYSTEMS = frozenset(OsvCveProvider._ECOSYSTEMS)


@dataclass
class CweDetail:
    id: str
    name: str
    description: str = ""
    mitigation: str = ""

    @property
    def url(self) -> str:
        return f"https://cwe.mitre.org/data/definitions/{self.id.split('-')[-1]}.html"


@dataclass
class LibraryAssessment:
    library: str
    package: str = ""            # package name in its ecosystem (PyPI/npm/…)
    cpe_product: str = ""
    version: str | None = None
    ecosystem: str = ""          # pypi | npm | maven | go | cargo | nuget | packagist
                                 # ("" for a C/C++ system library: CPE only, no package manager)
    cves: list[CveInfo] = field(default_factory=list)
    direct: bool = True          # direct dependency vs pulled in transitively
    version_precise: bool = False  # version came from a lockfile (exact), not a range
    affected: str = "unknown"    # affected | unaffected | unknown (vs the resolved version)


@dataclass
class Assessment:
    cwe_details: dict[str, CweDetail] = field(default_factory=dict)
    libraries: list[LibraryAssessment] = field(default_factory=list)
    versions: dict[str, str] = field(default_factory=dict)
    online: bool = False
    source: str = ""
    notes: list[str] = field(default_factory=list)

    def all_cves(self) -> list[CveInfo]:
        return [c for lib in self.libraries for c in lib.cves]

    def worst_severity(self) -> str:
        sevs = [c.severity for c in self.all_cves()]
        return max(sevs, key=lambda s: _RANK.get(s, 0)) if sevs else "none"


def assess(result, kb: KnowledgeBase | None = None, online: bool = False,
           provider: CveProvider | None = None, source: str = "osv",
           cpe_provider: CveProvider | None = None,
           refresh: bool = False) -> Assessment:
    """Produce the CWE + CVE assessment for a `ScanResult`.

    `source` selects the CVE backend when `online` and no explicit `provider` is
    given: "osv" (default, PURL-based, recommended) or "nvd" (CPE-based).

    `cpe_provider` overrides the CPE backend used for libraries the PURL backend cannot
    address (C/C++ system libraries, whose advisories are published against a CPE).

    `refresh` bypasses the on-disk CVE cache (otherwise entries live 24 h, see
    ``SHORSIGHT_CVE_CACHE_HOURS``); an expired entry is still used if the lookup fails.
    """
    kb = kb or default_knowledge_base()
    versions = getattr(result, "versions", {}) or {}
    dependencies = getattr(result, "dependencies", {}) or {}
    if provider is None:
        if not online:
            provider = NullCveProvider()
        elif source == "nvd":
            provider = NvdCveProvider(max_age=0 if refresh else None)
        else:
            provider = OsvCveProvider(max_age=0 if refresh else None)
    # NVD matches by CPE product; OSV (and the null/test providers) match by PyPI name
    use_cpe = isinstance(provider, NvdCveProvider)

    # Lazily built CPE backend for libraries the PURL backend cannot address (C/C++).
    # Offline or with an explicit provider under test, there is nothing to fall back to.
    _fallback: list = []

    def _cpe_fallback():
        if not online:
            return cpe_provider
        if cpe_provider is not None:
            return cpe_provider
        if not _fallback:
            _fallback.append(NvdCveProvider(max_age=0 if refresh else None))
        return _fallback[0]

    # --- CWE details across all detected algorithms ---------------------
    cwe_details: dict[str, CweDetail] = {}
    for f in result.findings:
        if not f.algorithm:
            continue
        for cwe_id in f.algorithm.cwe:
            if cwe_id in cwe_details:
                continue
            info = kb.cwe(cwe_id)
            if info:
                cwe_details[cwe_id] = CweDetail(
                    id=cwe_id, name=info.get("name", ""),
                    description=info.get("description", ""),
                    mitigation=info.get("mitigation", ""))
            else:
                cwe_details[cwe_id] = CweDetail(id=cwe_id, name="(uncatalogued)")

    # --- per-library CVE lookup ----------------------------------------
    distinct_libs = sorted({f.library for f in result.findings if f.library})
    library_assessments: list[LibraryAssessment] = []
    for lib in distinct_libs:
        ecosystem, packages, cpe = _resolve_library(kb, lib, dependencies)
        package = _pick_package(ecosystem, packages, dependencies)
        key = dep_key(ecosystem, package) if package else ""
        dep = (dependencies.get(ecosystem, {}) or {}).get(key) if key else None
        version = (dep.version if dep else None) or versions.get(ecosystem, {}).get(key)
        precise = bool(dep and dep.exact)
        direct = dep.direct if dep else True
        # only assert a version match to the CVE backend when the version is *exact*
        # (a lockfile); a manifest range's lower bound would mislead the range check.
        query_version = version if precise else None
        # Route to a backend that can actually answer for this library. The PURL backend
        # (OSV) only knows language package ecosystems; a C/C++ library lives in Conan/vcpkg
        # or is vendored, and its advisories are published against a CPE. Rather than
        # silently skipping it, fall back to the CPE backend for that library alone.
        if use_cpe or ecosystem not in OSV_ECOSYSTEMS:
            product, backend = cpe, (provider if use_cpe else _cpe_fallback())
        else:
            product, backend = package, provider
        cves: list[CveInfo] = []
        if product and backend is not None:
            cves = backend.find_cves(product, query_version, ecosystem)
        if not precise:
            affected = "unknown"                       # version not pinned -> can't decide
        else:
            affected = "affected" if cves else "unaffected"
        library_assessments.append(LibraryAssessment(
            library=lib, package=package, cpe_product=cpe, version=version,
            ecosystem=ecosystem, cves=cves, direct=direct,
            version_precise=precise, affected=affected))

    notes = list(getattr(provider, "notes", []))
    if online and not any(la.cves for la in library_assessments):
        notes.append("No CVEs matched (check versions/CPE mapping or network).")

    return Assessment(
        cwe_details=cwe_details,
        libraries=library_assessments,
        versions=versions,
        online=online,
        source=("nvd" if use_cpe else source) if online else "",
        notes=notes,
    )


# historical per-ecosystem key in package_meta ({"pypi": "cryptography"}), kept working
# alongside the generic {"ecosystem": …, "packages": [...]} form used by the other languages.
_LEGACY_KEYS = ("pypi", "npm")


def _package_identity(meta: dict) -> tuple[str, list[str], str]:
    """(ecosystem, candidate package names, cpe_product) from one package_meta entry.

    Several candidates are allowed because a single display name can map to several
    artifacts — "Bouncy Castle" ships as bcprov-jdk18on / -jdk15on / bcpkix-… — and only
    the scanned project can say which one it actually uses.
    """
    cpe = meta.get("cpe_product", "")
    ecosystem = meta.get("ecosystem")
    if ecosystem:
        packages = meta.get("packages") or ([meta["package"]] if meta.get("package") else [])
        return ecosystem, [p for p in packages if p], cpe
    for key in _LEGACY_KEYS:
        if meta.get(key):
            return key, [meta[key]], cpe
    return "", [], cpe          # e.g. C/C++ system libraries: CPE only, no package manager


def _resolve_library(kb: KnowledgeBase, lib: str,
                     dependencies: dict | None = None) -> tuple[str, list[str], str]:
    """Map a detected library display name to (ecosystem, candidate packages, cpe_product).

    Every language catalog is searched, so a Java/Go/Rust/C#/PHP library resolves to its
    Maven/Go/crates.io/NuGet/Packagist identity just like a Python or JavaScript one.

    A display name can be claimed by two catalogs — ``bcrypt`` exists on both PyPI and npm,
    ``OpenSSL`` in the C and C++ catalogs. The scanned project's declared dependencies break
    the tie: an identity whose package is actually declared wins, then one whose ecosystem is
    present at all, and only then the first catalog in file order.
    """
    deps = dependencies or {}
    candidates = []
    for lang in kb.languages():
        meta = kb.package_meta(lang, lib)
        if meta:
            candidates.append(_package_identity(meta))
    if not candidates:
        return "", [], ""

    def rank(identity) -> int:
        ecosystem, packages, _cpe = identity
        pkgs = deps.get(ecosystem) or {}
        if any(dep_key(ecosystem, p) in pkgs for p in packages):
            return 0                       # the project declares this very package
        return 1 if pkgs else 2            # ...or at least uses this ecosystem
    return min(candidates, key=rank)


def _pick_package(ecosystem: str, packages: list[str], dependencies: dict) -> str:
    """The candidate the project actually declares, else the first (canonical) one."""
    pkgs = (dependencies.get(ecosystem) or {})
    return next((p for p in packages if dep_key(ecosystem, p) in pkgs),
                packages[0] if packages else "")
