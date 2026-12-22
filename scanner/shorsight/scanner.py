"""Orchestration: run the right detector over every source file in a target."""
from __future__ import annotations

import os
from dataclasses import dataclass, field

from .assessment import installed
from .assessment.manifests import extract_dependencies
from .coverage import survey
from .detectors import DETECTORS, EXTENSIONS
from .images import is_image_ref
from .knowledge.base import KnowledgeBase, default_knowledge_base
from .model import Finding
from .sources import is_git_url, iter_source_files, resolve_target


def _read_bytes(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


@dataclass
class ScanResult:
    target_name: str
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    errors: list[str] = field(default_factory=list)
    versions: dict[str, dict[str, str]] = field(default_factory=dict)  # ecosystem -> {name: version}
    dependencies: dict = field(default_factory=dict)                   # ecosystem -> {name: Dep}
    sources: list[dict] = field(default_factory=list)                  # [{"label":…, "kind":…}]


_PCAP_EXT = {".pcap", ".pcapng", ".cap"}


def _tag_source(findings: list[Finding], label: str, kind: str) -> None:
    """Stamp the provenance (which repo / capture) onto every finding."""
    for f in findings:
        f.location.source = label
        f.location.source_kind = kind


class _NoProgress:
    """Null object so the scan body never has to branch on `progress is None`."""

    def target(self, label: str) -> None: ...
    def stage(self, text: str) -> None: ...
    def start(self, phase: str, total: int) -> None: ...
    def advance(self, n: int = 1) -> None: ...
    def done(self, summary: str = "") -> None: ...

    prefix = ""


def scan_target(target: str, languages: set[str] | None = None,
                kb: KnowledgeBase | None = None, progress=None) -> ScanResult:
    """Resolve `target` (path, git URL, or pcap file) and scan it for cryptography.

    `progress` is an optional reporter (see :mod:`shorsight.progress`) that is told how
    many files this target holds and then advanced once per file, so a caller can draw a
    determinate progress bar. Passing nothing keeps the scan silent."""
    kb = kb or default_knowledge_base()
    p = progress or _NoProgress()

    # network capture: a local pcap file is scanned for transport crypto
    if os.path.isfile(target) and os.path.splitext(target)[1].lower() in _PCAP_EXT:
        try:
            from .network import scan_pcap
        except ImportError as e:
            raise RuntimeError("pcap scanning needs the 'dpkt' package: "
                               'pip install -e ".[pcap]"') from e
        label = os.path.basename(target)
        p.target(label)
        p.stage("reassembling capture…")
        result = ScanResult(target_name=label, sources=[{"label": label, "kind": "network"}])
        result.findings = scan_pcap(target, kb=kb)
        _tag_source(result.findings, label, "network")
        result.files_scanned = 1
        return result

    # Tier C: a manual-asset file or an importable CycloneDX CBOM, given directly.
    if os.path.isfile(target) and os.path.splitext(target)[1].lower() == ".json":
        from .detectors.manual import import_assets
        try:
            data = _read_bytes(target)
        except OSError:
            data = b""
        findings, ekind = import_assets(os.path.basename(target), kb, data)
        if ekind:
            label = os.path.basename(target)
            p.target(label)
            p.stage("importing declared assets…")
            _tag_source(findings, label, ekind)
            result = ScanResult(target_name=label, sources=[{"label": label, "kind": ekind}])
            result.findings = findings
            result.files_scanned = 1
            return result

    exts = {ext for ext, lang in EXTENSIONS.items()
            if languages is None or lang in languages}
    # `.h` is shared by C and C++ (default: C). When the caller asks specifically for
    # C++ (and not C), route `.h` headers to the C++ detector so header-only C++
    # libraries (e.g. jwt-cpp) are covered.
    h_as_cpp = languages is not None and "cpp" in languages and "c" not in languages
    if h_as_cpp:
        exts.add(".h")
    detectors = {lang: cls(kb) for lang, cls in DETECTORS.items()
                 if languages is None or lang in languages}
    # Acquisition dominates a remote scan (a big clone is most of the wall time), so name
    # what is actually happening rather than a generic "acquiring…".
    p.stage("exporting container image…" if is_image_ref(target)
            else "cloning repository…" if is_git_url(target)
            else "reading target…")
    with resolve_target(target) as resolved:
        p.target(resolved.display_name)
        kind = resolved.kind
        source = {"label": resolved.display_name, "kind": kind}
        if resolved.web_url:        # open-source repo: enable clickable deep links
            source["web_url"] = resolved.web_url
            source["host"] = resolved.host or "other"
            source["commit"] = resolved.commit or ""
            source["path_prefix"] = resolved.path_prefix or ""
        if resolved.digest:         # container image: pin what was actually scanned
            source["digest"] = resolved.digest
        result = ScanResult(target_name=resolved.display_name, sources=[source])
        result.errors.extend(resolved.notes)
        # List both walks up front: a determinate progress bar needs the denominator
        # before the first file is parsed, and an honest one needs it to be the real
        # file count rather than an estimate. The cost is holding the paths in memory
        # (~265 bytes/file, so ~13 MB for a 50k-file tree) — small next to the findings
        # the scan itself accumulates, and the walk is cheap next to parsing.
        p.stage("indexing files…")
        code_files = list(iter_source_files(resolved.root, exts))
        artifact_files = _artifact_files(resolved.root, languages)
        parsed: list[str] = []
        p.start("files", len(code_files) + len(artifact_files))
        for relpath, abspath in code_files:
            p.advance()
            suffix = os.path.splitext(abspath)[1]
            lang = "cpp" if (h_as_cpp and suffix == ".h") else EXTENSIONS.get(suffix)
            detector = detectors.get(lang)
            if not detector:
                continue
            try:
                with open(abspath, "r", encoding="utf-8", errors="replace") as fh:
                    source = fh.read()
            except OSError as e:
                result.errors.append(f"{relpath}: {e}")
                continue
            for f in detector.scan(relpath, source):
                result.findings.append(f)
            result.files_scanned += 1
            parsed.append(lang)
        if languages is None:              # a restricted scan leaves things out on purpose
            result.sources[0]["coverage"] = survey(resolved.root, parsed)
        _tag_source(result.findings, resolved.display_name, kind)
        # crypto beyond source code (certs / configs / keystores / manual) — one
        # walk dispatching by file type, each finding tagged with its own provenance kind.
        for f, n in _scan_artifacts(artifact_files, kb, languages, progress=p):
            f.location.source = resolved.display_name
            result.findings.append(f)
            result.files_scanned += n
        # capture declared dependency versions while the files still exist
        p.stage("reading dependency manifests…")
        result.dependencies = extract_dependencies(resolved.root)
        if kind == "image" and (languages is None or "installed" in languages):
            # a deployed artefact declares nothing: read what is *installed* instead
            # (OS package databases + the language runtimes' own metadata)
            p.stage("reading installed packages…")
            packages, notes = installed.collect(resolved.root, kb)
            package_findings = installed.findings(packages)
            _tag_source(package_findings, resolved.display_name, "image")
            result.findings.extend(package_findings)
            result.errors.extend(notes)
            for eco, pkgs in installed.as_dependencies(packages).items():
                result.dependencies.setdefault(eco, {}).update(pkgs)
        result.versions = {eco: {n: d.version for n, d in pkgs.items() if d.version}
                           for eco, pkgs in result.dependencies.items()}
    return result


def _artifact_wants(languages) -> tuple[bool, bool, bool, bool]:
    """Which non-code artifact kinds this scan covers: (certs, configs, keystores, manual).

    Certificates and keystores additionally need the optional `cryptography` package, so
    without the `[certs]` extra they are off regardless of what was requested."""
    from .detectors.certs import _HAS_CRYPTOGRAPHY as _crypto

    return ((languages is None or "certs" in languages) and _crypto,
            languages is None or "configs" in languages,
            (languages is None or "keystores" in languages) and _crypto,
            languages is None or "manual" in languages)


def _artifact_files(root: str, languages) -> list[tuple[str, str]]:
    """List the cert / config / keystore / manifest files under `root`.

    Split out of :func:`_scan_artifacts` so the caller can count them *before* parsing
    starts and give the progress bar a real denominator."""
    from .detectors.certs import CERT_EXTENSIONS
    from .detectors.configs import is_config_file
    from .detectors.keystores import KEYSTORE_EXTENSIONS

    want_certs, want_configs, want_keys, want_manual = _artifact_wants(languages)
    exts: set[str] = set()
    if want_certs:
        exts |= CERT_EXTENSIONS
    if want_keys:
        exts |= set(KEYSTORE_EXTENSIONS)
    if want_manual:
        exts.add(".json")
    return list(iter_source_files(root, exts, is_config_file if want_configs else None))


def _scan_artifacts(files, kb: KnowledgeBase, languages, progress=None):
    """Dispatch cert / config / keystore / manifest files to their parsers.

    `files` is the (relpath, abspath) list from :func:`_artifact_files`. Each yielded
    finding has its `source_kind` set; yields (finding, files_increment)."""
    from .detectors.certs import CERT_EXTENSIONS, scan_certificate
    from .detectors.configs import is_config_file, scan_config
    from .detectors.keystores import KEYSTORE_EXTENSIONS, scan_keystore
    from .detectors.manual import import_assets, is_manifest

    p = progress or _NoProgress()
    want_certs, want_configs, want_keys, want_manual = _artifact_wants(languages)

    def emit(findings, kind):
        for i, f in enumerate(findings):
            f.location.source_kind = kind
            yield f, (1 if i == 0 else 0)

    for relpath, abspath in files:
        p.advance()
        name = os.path.basename(abspath)
        ext = os.path.splitext(name)[1].lower()
        try:
            if want_certs and ext in CERT_EXTENSIONS:
                yield from emit(scan_certificate(relpath, kb, _read_bytes(abspath)), "certificate")
            elif want_keys and ext in KEYSTORE_EXTENSIONS:
                yield from emit(scan_keystore(relpath, kb, _read_bytes(abspath)), "keystore")
            elif want_configs and is_config_file(name):
                with open(abspath, "r", encoding="utf-8", errors="replace") as fh:
                    yield from emit(scan_config(relpath, kb, fh.read()), "config")
            elif want_manual and ext == ".json" and is_manifest(name):
                findings, kind = import_assets(relpath, kb, _read_bytes(abspath))
                yield from emit(findings, kind)
        except OSError:
            continue


def _short_label(target: str) -> str:
    """A progress label for `target` before it is resolved.

    A URL or an image ref is already short and identifies itself, so it is kept whole;
    a long local path is reduced to its last component, which is what the resolved
    target will be called anyway."""
    if is_image_ref(target) or "://" in target or target.startswith("git@"):
        return target
    return os.path.basename(os.path.abspath(target.rstrip("/"))) or target


def scan_targets(targets: list[str], languages: set[str] | None = None,
                 kb: KnowledgeBase | None = None, progress=None) -> ScanResult:
    """Scan several targets (repos / paths / pcaps) into one combined inventory.

    With a `progress` reporter each target gets its own bar and, once finished, leaves a
    one-line summary behind — so a multi-source scan reads as a running log."""
    kb = kb or default_knowledge_base()
    p = progress or _NoProgress()
    combined = ScanResult(target_name="")
    multi = len(targets) > 1
    for i, target in enumerate(targets, 1):
        if multi:
            p.prefix = f"[{i}/{len(targets)}] "
        p.target(_short_label(target))
        r = scan_target(target, languages=languages, kb=kb, progress=progress)
        # With one target the caller's own "wrote CBOM -> … (N files)" line already
        # reports this, so only a multi-source run leaves a per-target trail behind.
        p.done(f"scanned {r.target_name}: {r.files_scanned} file(s), "
               f"{len(r.findings)} finding(s)" if multi else "")
        combined.findings.extend(r.findings)
        combined.files_scanned += r.files_scanned
        combined.errors.extend(r.errors)
        combined.sources.extend(r.sources)
        for eco, versions in r.versions.items():
            combined.versions.setdefault(eco, {}).update(versions)
        for eco, deps in r.dependencies.items():
            combined.dependencies.setdefault(eco, {}).update(deps)
    labels = [s["label"] for s in combined.sources]
    combined.target_name = (labels[0] if len(labels) == 1
                            else f"inventory ({len(labels)} sources)")
    return combined
