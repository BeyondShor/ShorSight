"""Extract installed/declared package versions from dependency manifests.

Version precision turns library CVE matching from "any CVE ever filed against
this product" into "CVEs affecting the version actually used". Best-effort and
dependency-free (uses stdlib tomllib for pyproject).
"""
from __future__ import annotations

import json
import os
import re

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover — Python 3.10: the same API as a package
    try:
        import tomli as tomllib
    except ModuleNotFoundError:
        tomllib = None

# name (extras) (op) version  -> capture name + first version literal
_REQ = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*"
    r"(?:[<>=!~]=?\s*([0-9][0-9A-Za-z.\-]*))?"
)
_DEP_SPEC = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*"
    r"[<>=!~]=?\s*([0-9][0-9A-Za-z.\-]*)"
)


def _norm(name: str) -> str:
    # PEP 503 normalization (so "PyNaCl" == "pynacl")
    return re.sub(r"[-_.]+", "-", name).lower()


def dep_key(ecosystem: str, name: str) -> str:
    """The lookup key a package name is stored under, per ecosystem.

    Manifests spell package names inconsistently (``PyNaCl`` vs ``pynacl``,
    ``BCrypt.Net-Next`` vs ``bcrypt.net-next``), so the maps are keyed by a normalized
    form while the knowledge base keeps the canonical spelling to query the CVE backend
    with. PyPI additionally folds ``-``/``_``/``.`` together (PEP 503).
    """
    return _norm(name) if ecosystem == "pypi" else (name or "").lower()


def _add(out: dict[str, str], name: str, version: str | None) -> None:
    if name and version and _norm(name) not in out:
        out[_norm(name)] = version


def _parse_requirements(text: str, out: dict[str, str]) -> None:
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _REQ.match(line)
        if m:
            _add(out, m.group(1), m.group(2))


def _parse_pyproject(text: str, out: dict[str, str]) -> None:
    if not tomllib:
        return
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return
    # PEP 621
    for dep in data.get("project", {}).get("dependencies", []) or []:
        m = _DEP_SPEC.match(dep)
        if m:
            _add(out, m.group(1), m.group(2))
    # Poetry
    poetry = data.get("tool", {}).get("poetry", {})
    if isinstance(poetry, dict):
        for name, spec in (poetry.get("dependencies", {}) or {}).items():
            if name.lower() == "python":
                continue
            ver = _poetry_version(spec)
            m = re.search(r"([0-9][0-9A-Za-z.\-]*)", ver or "")
            if m:
                _add(out, name, m.group(1))


def _poetry_version(spec) -> str:
    """Resolve a Poetry dependency spec to a version string. A spec may be a string
    (`"^2.0"`), a table (`{version = "^2.0", ...}`), or a *list* of tables (a
    multiple-constraints dependency); take the first version found."""
    if isinstance(spec, str):
        return spec
    if isinstance(spec, dict):
        return spec.get("version", "") or ""
    if isinstance(spec, list):
        for item in spec:
            ver = _poetry_version(item)
            if ver:
                return ver
    return ""


def _parse_package_json(text: str, out: dict[str, str]) -> None:
    try:
        data = json.loads(text)
    except ValueError:
        return
    for key in ("dependencies", "devDependencies",
                "peerDependencies", "optionalDependencies"):
        for name, spec in (data.get(key) or {}).items():
            m = re.search(r"([0-9][0-9A-Za-z.\-]*)", str(spec))
            if m:
                out.setdefault(name.lower(), m.group(1))   # npm names are case-insensitive


# ---------------------------------------------------------------------------- #
# Lockfiles: exact + transitive versions (vs. manifests' ranges + direct only).
# ---------------------------------------------------------------------------- #
def _parse_poetry_lock(text: str, out: dict[str, str]) -> None:
    if not tomllib:
        return
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return
    for pkg in data.get("package", []) or []:
        if isinstance(pkg, dict):
            _add(out, pkg.get("name", ""), pkg.get("version", ""))


def _parse_cargo_lock(text: str, out: dict[str, str]) -> None:
    if not tomllib:
        return
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return
    for pkg in data.get("package", []) or []:
        if isinstance(pkg, dict) and pkg.get("name") and pkg.get("version"):
            out.setdefault(pkg["name"].lower(), pkg["version"])


def _parse_package_lock(text: str, out: dict[str, str]) -> set[str]:
    """npm package-lock (v1/v2/v3) -> exact versions for all deps; returns DIRECT names."""
    try:
        data = json.loads(text)
    except ValueError:
        return set()
    direct: set[str] = set()
    pkgs = data.get("packages")
    if isinstance(pkgs, dict):                     # lockfile v2/v3
        for key, meta in pkgs.items():
            if not isinstance(meta, dict):
                continue
            if key == "":                          # the root project: its deps are direct
                for grp in ("dependencies", "devDependencies", "optionalDependencies"):
                    direct |= {n.lower() for n in (meta.get(grp) or {})}
                continue
            name = key.split("node_modules/")[-1]
            if name and meta.get("version"):
                out.setdefault(name.lower(), meta["version"])
    deps = data.get("dependencies")
    if isinstance(deps, dict):                     # lockfile v1 (nested)
        def walk(d):
            for name, meta in d.items():
                if isinstance(meta, dict) and meta.get("version"):
                    out.setdefault(name.lower(), meta["version"])
                    walk(meta.get("dependencies") or {})
        walk(deps)
    return direct


_YARN_ENTRY = re.compile(r'^"?([^@"\s][^@"]*)@', re.MULTILINE)
_YARN_VER = re.compile(r'^\s+version:?\s+"?([0-9][0-9A-Za-z.\-+]*)"?', re.MULTILINE)


def _parse_yarn_lock(text: str, out: dict[str, str]) -> None:
    for block in re.split(r"\n(?=\S)", text):
        if block.lstrip().startswith("#") or ":" not in block:
            continue
        header = block.split("\n", 1)[0]
        names = {m.group(1) for m in _YARN_ENTRY.finditer(header.replace(",", "\n"))}
        ver = _YARN_VER.search(block)
        if names and ver:
            for n in names:
                out.setdefault(n.lower(), ver.group(1))


def _parse_go_mod(text: str, out: dict[str, str], direct: set[str]) -> None:
    for m in re.finditer(r'^\s*(?:require\s+)?([^\s()]+/[^\s]+)\s+v([0-9][^\s]*?)(\s*//\s*indirect)?\s*$',
                         text, re.MULTILINE):
        module, ver, indirect = m.group(1), m.group(2), m.group(3)
        out.setdefault(module.lower(), ver)
        if not indirect:
            direct.add(module.lower())


def _parse_go_sum(text: str, out: dict[str, str]) -> None:
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].startswith("v"):
            out.setdefault(parts[0].lower(), parts[1].split("/")[0].lstrip("v"))


def _parse_composer_json(text: str, out: dict[str, str]) -> None:
    """Packagist manifest: `require` / `require-dev` (version *ranges*)."""
    try:
        data = json.loads(text)
    except ValueError:
        return
    for key in ("require", "require-dev"):
        for name, spec in (data.get(key) or {}).items():
            if "/" not in name:                     # skip php / ext-* platform requirements
                continue
            m = re.search(r"([0-9][0-9A-Za-z.\-]*)", str(spec))
            if m:
                out.setdefault(name.lower(), m.group(1))


def _parse_composer_lock(text: str, out: dict[str, str]) -> None:
    """Packagist lockfile: exact + transitive versions."""
    try:
        data = json.loads(text)
    except ValueError:
        return
    for key in ("packages", "packages-dev"):
        for pkg in data.get(key) or []:
            if isinstance(pkg, dict) and pkg.get("name") and pkg.get("version"):
                out.setdefault(pkg["name"].lower(), str(pkg["version"]).lstrip("v"))


_CSPROJ_REF = re.compile(
    r'<PackageReference\s+[^>]*Include\s*=\s*"([^"]+)"[^>]*?'
    r'(?:Version\s*=\s*"([^"]+)")?[^>]*/?>', re.IGNORECASE)


def _parse_csproj(text: str, out: dict[str, str]) -> None:
    """NuGet project file: `<PackageReference Include="X" Version="Y" />` (ranges)."""
    for m in _CSPROJ_REF.finditer(text):
        ver = re.search(r"([0-9][0-9A-Za-z.\-]*)", m.group(2) or "")
        if ver:
            out.setdefault(m.group(1).lower(), ver.group(1))


def _parse_packages_lock(text: str, out: dict[str, str]) -> set[str]:
    """NuGet lockfile: exact `resolved` versions; returns the DIRECT package names."""
    try:
        data = json.loads(text)
    except ValueError:
        return set()
    direct: set[str] = set()
    for framework in (data.get("dependencies") or {}).values():
        if not isinstance(framework, dict):
            continue
        for name, meta in framework.items():
            if not isinstance(meta, dict):
                continue
            if meta.get("resolved"):
                out.setdefault(name.lower(), str(meta["resolved"]))
            if str(meta.get("type", "")).lower() == "direct":
                direct.add(name.lower())
    return direct


# --------------------------------------------------------------------------- #
# C/C++: Conan / vcpkg, plus the version header a vendored library carries.
# --------------------------------------------------------------------------- #
_CONAN_REQ = re.compile(r"^\s*([A-Za-z][\w.+-]*)/([0-9][\w.+-]*)", re.MULTILINE)


def _parse_conanfile(text: str, out: dict[str, str]) -> None:
    """Conan recipe: `[requires]` lines in conanfile.txt, `requires = "openssl/3.1.4"`
    (or a tuple/list of them) in conanfile.py."""
    section = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1].lower()
            continue
        if section in (None, "requires", "tool_requires", "build_requires", "test_requires"):
            for m in _CONAN_REQ.finditer(stripped.strip("\"' ,()[]")):
                out.setdefault(m.group(1).lower(), m.group(2))


def _parse_conan_lock(text: str, out: dict[str, str]) -> None:
    """Conan lockfile: pinned `name/version#revision` references (exact)."""
    try:
        data = json.loads(text)
    except ValueError:
        return
    refs: list = []
    graph = data.get("graph_lock") or {}
    for node in (graph.get("nodes") or {}).values():          # Conan 1.x
        if isinstance(node, dict) and node.get("ref"):
            refs.append(node["ref"])
    for group in ("requires", "build_requires", "python_requires"):   # Conan 2.x
        refs.extend(data.get(group) or [])
    for ref in refs:
        m = _CONAN_REQ.match(str(ref))
        if m:
            out.setdefault(m.group(1).lower(), m.group(2))


def _parse_vcpkg_json(text: str, out: dict[str, str]) -> None:
    """vcpkg manifest: dependencies are often baseline-pinned (no version); take a
    `version>=` when one is given, and record nothing rather than guessing otherwise."""
    try:
        data = json.loads(text)
    except ValueError:
        return
    # only `dependencies` — the manifest's own name/version describes the *project*,
    # not a library it uses.
    for dep in data.get("dependencies") or []:
        if isinstance(dep, dict) and dep.get("name"):
            ver = dep.get("version>=") or dep.get("version") or dep.get("version-string")
            if ver:
                out.setdefault(str(dep["name"]).lower(), str(ver))


# A vendored C library states its own version in a header. That is the most reliable
# source there is — it is the version actually compiled in — so it counts as *exact*.
# header basename -> (conan package name, regex capturing the version string)
_C_VERSION_HEADERS = {
    "opensslv.h": ("openssl", re.compile(
        r'#\s*define\s+OPENSSL_(?:FULL_)?VERSION_(?:STR|TEXT)\s+"(?:OpenSSL\s+)?([0-9][\w.]*)')),
    "version.h": ("", re.compile(
        r'#\s*define\s+(SODIUM|MBEDTLS|LIBWOLFSSL)_VERSION_STRING\s+"([0-9][\w.]*)"')),
    "build_info.h": ("mbedtls", re.compile(
        r'#\s*define\s+MBEDTLS_VERSION_STRING\s+"([0-9][\w.]*)"')),
    "gcrypt.h": ("libgcrypt", re.compile(r'#\s*define\s+GCRYPT_VERSION\s+"([0-9][\w.]*)"')),
}
_C_HEADER_OWNER = {"SODIUM": "libsodium", "MBEDTLS": "mbedtls", "LIBWOLFSSL": "wolfssl"}


def _parse_c_version_header(name: str, text: str, out: dict[str, str]) -> None:
    """Read the version a vendored C library defines about itself."""
    package, pattern = _C_VERSION_HEADERS[name]
    m = pattern.search(text)
    if not m:
        return
    if package:
        out.setdefault(package, m.group(1))
    else:                                        # shared `version.h`: the macro names the owner
        out.setdefault(_C_HEADER_OWNER[m.group(1)], m.group(2))


def _parse_pom(text: str, out: dict[str, str]) -> None:
    for m in re.finditer(r"<dependency>(.*?)</dependency>", text, re.DOTALL):
        body = m.group(1)
        g = re.search(r"<groupId>([^<]+)</groupId>", body)
        a = re.search(r"<artifactId>([^<]+)</artifactId>", body)
        v = re.search(r"<version>([^<$]+)</version>", body)        # skip ${properties}
        if g and a and v:
            out.setdefault(f"{g.group(1).strip()}:{a.group(1).strip()}".lower(), v.group(1).strip())


class Dep:
    """A resolved dependency: version, whether it's a direct dep, and whether the
    version is *exact* (from a lockfile) vs a manifest range."""
    __slots__ = ("direct", "exact", "version")

    def __init__(self, version=None, direct=False, exact=False):
        self.version, self.direct, self.exact = version, direct, exact


_SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "target", "vendor"}
_MANIFEST_FILES = {"pyproject.toml", "poetry.lock", "package.json", "package-lock.json",
                   "yarn.lock", "go.mod", "go.sum", "cargo.lock", "pom.xml",
                   "composer.json", "composer.lock", "packages.lock.json",
                   "conanfile.txt", "conanfile.py", "conan.lock", "vcpkg.json"}
_ECOSYSTEMS = ("pypi", "npm", "go", "cargo", "maven", "nuget", "packagist", "conan")


def extract_dependencies(root: str) -> dict[str, dict[str, Dep]]:
    """Resolve dependencies per ecosystem: exact + transitive from lockfiles, direct
    flagged from manifests. {eco: {name: Dep}}. Lockfile (exact) versions win."""
    manifest: dict[str, dict[str, str]] = {e: {} for e in _ECOSYSTEMS}
    lock: dict[str, dict[str, str]] = {e: {} for e in manifest}
    direct: dict[str, set[str]] = {e: set() for e in manifest}
    if os.path.isfile(root):
        root = os.path.dirname(root) or "."

    def collect(parse_fn, eco: str, text: str) -> None:
        """Parse a manifest's *direct* deps into manifest[eco] and mark them direct."""
        found: dict[str, str] = {}
        parse_fn(text, found)
        manifest[eco].update(found)
        direct[eco].update(found)

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fn in filenames:
            low = fn.lower()
            # only manifest/lockfiles are relevant — check the *name* before reading,
            # so we never slurp a repo's large binaries/data files as text.
            if not (low in _MANIFEST_FILES or low.endswith(".csproj")
                    or low in _C_VERSION_HEADERS
                    or (low.startswith("requirements") and low.endswith(".txt"))):
                continue
            path = os.path.join(dirpath, fn)
            try:
                # only guard against a truly pathological file; real lockfiles
                # (even big monorepo package-lock.json) are well under this.
                if os.path.getsize(path) > 64_000_000:
                    continue
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            if low.startswith("requirements") and low.endswith(".txt"):
                collect(_parse_requirements, "pypi", text)
            elif low == "pyproject.toml":
                collect(_parse_pyproject, "pypi", text)
            elif low == "poetry.lock":
                _parse_poetry_lock(text, lock["pypi"])
            elif low == "package.json":
                collect(_parse_package_json, "npm", text)
            elif low == "package-lock.json":
                direct["npm"] |= _parse_package_lock(text, lock["npm"])
            elif low == "yarn.lock":
                _parse_yarn_lock(text, lock["npm"])
            elif low == "go.mod":
                _parse_go_mod(text, manifest["go"], direct["go"])
            elif low == "go.sum":
                _parse_go_sum(text, lock["go"])
            elif low == "cargo.lock":
                _parse_cargo_lock(text, lock["cargo"])
            elif low == "pom.xml":
                collect(_parse_pom, "maven", text)
            elif low == "composer.json":
                collect(_parse_composer_json, "packagist", text)
            elif low == "composer.lock":
                _parse_composer_lock(text, lock["packagist"])
            elif low == "packages.lock.json":
                direct["nuget"] |= _parse_packages_lock(text, lock["nuget"])
            elif low.endswith(".csproj"):
                collect(_parse_csproj, "nuget", text)
            elif low in ("conanfile.txt", "conanfile.py"):
                collect(_parse_conanfile, "conan", text)
            elif low == "conan.lock":
                _parse_conan_lock(text, lock["conan"])
            elif low == "vcpkg.json":
                collect(_parse_vcpkg_json, "conan", text)
            elif low in _C_VERSION_HEADERS:
                # the compiled-in version of a vendored library: as exact as it gets
                _parse_c_version_header(low, text, lock["conan"])

    deps: dict[str, dict[str, Dep]] = {}
    for eco, declared in manifest.items():
        names = set(declared) | set(lock[eco])
        out: dict[str, Dep] = {}
        for n in names:
            exact = n in lock[eco]
            version = lock[eco].get(n) or declared.get(n)
            out[n] = Dep(version=version, direct=(n in direct[eco]), exact=exact)
        if out:
            deps[eco] = out
    return deps


def extract_versions(root: str) -> dict[str, dict[str, str]]:
    """Back-compat: flat {ecosystem: {name: version}} derived from extract_dependencies."""
    return {eco: {n: d.version for n, d in pkgs.items() if d.version}
            for eco, pkgs in extract_dependencies(root).items()}
