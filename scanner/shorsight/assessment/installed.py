"""What is *installed* in a root filesystem — the inventory unit of a container image.

A source tree *declares* its dependencies (`requirements.txt`, `package-lock.json`) and
`manifests.py` reads those. A deployed artefact has no declarations: a base image simply
contains OpenSSL 3.2.6, and a runtime image contains whatever `pip install` put into
`site-packages`. The exact version is nevertheless written down — by the package manager
that installed it — so it can be read rather than guessed:

    apk / dpkg / rpm databases      ospackages.py (all five storage formats)
    *.dist-info/METADATA            an installed Python distribution
    *.egg-info/PKG-INFO             an older Python distribution
    node_modules/**/package.json    an installed npm package
    *.jar                           META-INF/maven/**/pom.properties, else the file name

Two deliberate boundaries:

* **Crypto only.** A package enters the inventory when the knowledge base recognises it as a
  cryptographic library. ShorSight is a cryptography inventory; enumerating an image's whole
  package list is an SBOM tool's job, and a 400-entry component list would bury the assets
  that matter.
* **Read, never guess.** A version that is not written in package metadata stays empty, and
  the assessment then reports ``affected: unknown`` instead of a range verdict.

Each installed package becomes an ``AssetType.LIBRARY`` finding (so it is a real component in
the CBOM, with its file evidence) **and** an *exact* dependency entry, which is what lets the
CVE stage answer precisely for it.
"""
from __future__ import annotations

import json
import os
import re
import zipfile
from dataclasses import dataclass

from ..model import AssetType, Finding, Location
from .manifests import Dep, dep_key
from .ospackages import collect_os_packages

MAX_METADATA_BYTES = 4 << 20        # a METADATA/package.json far beyond this is not real
MAX_JAR_BYTES = 256 << 20
_JAR_NAME = re.compile(r"^(?P<name>.+?)-(?P<version>\d[\w.\-]*?)(?:-(?:sources|javadoc))?\.jar$")
# directories that never hold installed packages worth reading (and are expensive to walk)
_SKIP = {".git", "proc", "sys", "dev", "__pycache__", ".cache"}


@dataclass
class InstalledPackage:
    """One installed crypto library, with the evidence it was read from."""

    ecosystem: str          # pypi | npm | maven | conan | …
    name: str               # the name the CVE backend is queried with
    version: str
    path: str               # evidence location, relative to the scan root
    library: str            # knowledge-base display name
    origin: str             # dist-info | egg-info | node_modules | jar | apk | dpkg | rpm


# ----------------------------------------------------------------------------- #
# package name -> knowledge-base library
# ----------------------------------------------------------------------------- #
def _reverse_index(kb) -> dict[tuple[str, str], str]:
    """``(ecosystem, package) -> library display name`` for every catalogued library.

    Maven packages are catalogued as ``groupId:artifactId`` — which is what a JAR's own
    ``pom.properties`` states, so that path resolves exactly. A JAR that carries no Maven
    metadata can only offer its file name (``bcprov-jdk18on-1.78.1.jar``), so the bare
    **artifactId** is indexed as a secondary key; without it the file-name fallback could
    never match anything and would be dead code."""
    index: dict[tuple[str, str], str] = {}
    for _lang, library, ecosystem, packages, _cpe in kb.package_identities():
        for package in packages:
            index.setdefault((ecosystem, dep_key(ecosystem, package)), library)
            if ecosystem == "maven" and ":" in package:
                artifact = package.split(":", 1)[1]
                index.setdefault((ecosystem, dep_key(ecosystem, artifact)), library)
    return index


# ----------------------------------------------------------------------------- #
# installed language distributions
# ----------------------------------------------------------------------------- #
def _read_text(path: str, limit: int = MAX_METADATA_BYTES) -> str:
    try:
        if os.path.getsize(path) > limit:
            return ""
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def parse_pkg_info(text: str) -> tuple[str, str]:
    """``METADATA``/``PKG-INFO`` (RFC822) -> (name, version)."""
    name = version = ""
    for line in text.splitlines():
        if not line or line[:1].isspace():
            continue
        key, sep, value = line.partition(":")
        if not sep:
            continue
        low = key.strip().lower()
        if low == "name" and not name:
            name = value.strip()
        elif low == "version" and not version:
            version = value.strip()
        if name and version:
            break
    return name, version


def parse_pom_properties(text: str) -> tuple[str, str]:
    """A JAR's ``META-INF/maven/**/pom.properties`` -> ("group:artifact", version).

    The knowledge base keys Maven libraries by ``groupId:artifactId``, which is exactly what
    this file states — so a JAR identifies itself precisely, without guessing from its name."""
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            fields[key.strip().lower()] = value.strip()
    group, artifact = fields.get("groupid", ""), fields.get("artifactid", "")
    if group and artifact:
        return f"{group}:{artifact}", fields.get("version", "")
    return "", ""


def _jar_identity(path: str) -> tuple[str, str]:
    """(name, version) for a JAR: from its embedded Maven metadata, else from its file name."""
    try:
        if os.path.getsize(path) > MAX_JAR_BYTES:
            return "", ""
        with zipfile.ZipFile(path) as jar:
            for entry in jar.namelist():
                if entry.startswith("META-INF/maven/") and entry.endswith("pom.properties"):
                    name, version = parse_pom_properties(
                        jar.read(entry).decode("utf-8", "replace"))
                    if name:
                        return name, version
    except (OSError, zipfile.BadZipFile, KeyError):
        pass
    m = _JAR_NAME.match(os.path.basename(path))
    return (m.group("name"), m.group("version")) if m else ("", "")


def collect_distributions(root: str, kb) -> list[InstalledPackage]:
    """Every installed language package under `root` the knowledge base knows as crypto.

    Note the inverted skip rule: for a source tree ``site-packages``/``node_modules`` are
    noise (``sources._SKIP_DIRS``), but in a deployed artefact they *are* the inventory.
    """
    index = _reverse_index(kb)
    out: list[InstalledPackage] = []

    def push(ecosystem: str, name: str, version: str, path: str, origin: str) -> None:
        if not name:
            return
        library = index.get((ecosystem, dep_key(ecosystem, name)))
        if not library:
            return
        out.append(InstalledPackage(
            ecosystem=ecosystem, name=name, version=version.strip(),
            path=path.replace(os.sep, "/"), library=library, origin=origin))

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP]
        rel_dir = os.path.relpath(dirpath, root)
        base = os.path.basename(dirpath)
        if base.endswith((".dist-info", ".egg-info")):
            meta = "METADATA" if base.endswith(".dist-info") else "PKG-INFO"
            if meta in filenames:
                name, version = parse_pkg_info(_read_text(os.path.join(dirpath, meta)))
                push("pypi", name, version, os.path.join(rel_dir, meta),
                     "dist-info" if base.endswith(".dist-info") else "egg-info")
            continue
        in_node_modules = "node_modules" in dirpath.split(os.sep)
        for filename in filenames:
            path = os.path.join(dirpath, filename)
            if filename == "package.json" and in_node_modules:
                try:
                    doc = json.loads(_read_text(path) or "{}")
                except ValueError:
                    continue
                if isinstance(doc, dict):
                    push("npm", str(doc.get("name") or ""), str(doc.get("version") or ""),
                         os.path.join(rel_dir, filename), "node_modules")
            elif filename.endswith(".jar"):
                name, version = _jar_identity(path)
                push("maven", name, version, os.path.join(rel_dir, filename), "jar")
    return out


# ----------------------------------------------------------------------------- #
# everything installed, as findings and as exact dependency versions
# ----------------------------------------------------------------------------- #
def collect(root: str, kb) -> tuple[list[InstalledPackage], list[str]]:
    """All installed crypto libraries under `root` (OS packages + language packages).

    Returns (packages, notes); a note means a database was found but could not be read, which
    the caller surfaces as a scan error so the gap is visible rather than silent."""
    os_result = collect_os_packages(root, kb)
    packages = [InstalledPackage(
        ecosystem=p.ecosystem, name=p.lookup_name or p.package, version=p.version,
        path=p.database, library=p.library, origin=p.manager) for p in os_result.packages]
    packages.extend(collect_distributions(root, kb))
    # one entry per (library, version, origin): the same library can legitimately appear
    # twice (an OS OpenSSL and a vendored one), but not twice from the same evidence
    seen: set[tuple[str, str, str, str]] = set()
    unique: list[InstalledPackage] = []
    for p in packages:
        key = (p.library, p.version, p.origin, p.path)
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique, list(os_result.notes)


def findings(packages: list[InstalledPackage]) -> list[Finding]:
    """Turn installed packages into ``library`` assets, so each is a CBOM component with
    its own evidence (which database or metadata file it was read from)."""
    out: list[Finding] = []
    for p in packages:
        version = f" {p.version}" if p.version else ""
        out.append(Finding(
            raw=f"{p.name}{version}", asset_type=AssetType.LIBRARY, algorithm=None,
            location=Location(file=p.path, line=0, symbol=p.name,
                              snippet=f"{p.origin}: {p.name}{version}"),
            evidence=f"installed {p.library}{version} ({p.origin})",
            detector=f"installed-{p.origin}", library=p.library,
            confidence=0.95, confidence_level="literal"))
    return out


def as_dependencies(packages: list[InstalledPackage]) -> dict[str, dict[str, Dep]]:
    """Installed versions as *exact* dependencies, keyed the way the CVE stage looks them up.

    Exactness is not a claim here but a fact: an installed package has one version. Where two
    records disagree (a distro OpenSSL and a vendored one), the first read wins and the other
    stays visible as its own library finding."""
    deps: dict[str, dict[str, Dep]] = {}
    for p in packages:
        if not p.ecosystem or not p.name or not p.version:
            continue
        bucket = deps.setdefault(p.ecosystem, {})
        bucket.setdefault(dep_key(p.ecosystem, p.name),
                          Dep(version=p.version, direct=True, exact=True))
    return deps
