"""Manual asset entry + CBOM import (Tier C — crypto beyond what we can scan).

Some crypto lives in systems no scanner reaches: HSMs, mainframes, OT/IoT, third-party
appliances. Rather than leave those as blind spots, ShorSight ingests them from a file:

  * **manual entry** — a small JSON the user authors by hand (documented in the README),
    listing assets ShorSight can't see, with the system they live in and a note. Unknown
    algorithms are kept and placed in *quantum-unknown* (never silently dropped).
  * **CBOM import** — an existing CycloneDX CBOM (from another tool, or a previous scan)
    merged into the inventory like any other source.

Both are JSON; the loader auto-detects which. Provenance is ``manual`` / ``imported``.
"""
from __future__ import annotations

import json

from ..knowledge.base import KnowledgeBase
from ..model import AssetType, ClassicalStatus, CryptoAlgorithm, Finding, Location, QuantumStatus

# CycloneDX cryptoProperties.assetType -> our AssetType
_ASSET_TYPE = {
    "algorithm": AssetType.ALGORITHM, "protocol": AssetType.PROTOCOL,
    "certificate": AssetType.CERTIFICATE, "related-crypto-material": AssetType.RELATED_MATERIAL,
}


def _unknown(name: str) -> CryptoAlgorithm:
    """A placeholder for an algorithm the knowledge base doesn't recognise — surfaced as
    quantum-unknown so a hand-entered/imported asset is reviewed, not assumed safe."""
    return CryptoAlgorithm(canonical=name, name=name, family="unknown",
                           classical=ClassicalStatus.UNKNOWN, quantum=QuantumStatus.UNKNOWN,
                           rationale="Manually entered / imported; not in the knowledge base — review.")


def _resolve(kb: KnowledgeBase, name: str) -> CryptoAlgorithm:
    # exact canonical/alias first, then extract from a compound/parametrised name
    # (e.g. "Classic McEliece 8192128" -> Classic-McEliece, "ML-KEM-1024" -> ML-KEM-1024),
    # and only fall back to a quantum-unknown placeholder when nothing is recognised.
    direct = kb.by_canonical(name) or kb.normalize(name)
    if direct:
        return direct
    matches = kb.matches_in_name(name)
    return matches[0] if matches else _unknown(name)


def is_manifest(name: str) -> bool:
    """Filenames that hold manual assets or an importable CBOM (dir scans pick these up)."""
    low = name.lower()
    return (low.endswith((".cbom.json", ".cdx.json"))
            or low in {"crypto-assets.json", ".shorsight-assets.json", "cbom.json"})


def _providing_libraries(doc: dict) -> dict[str, str]:
    """Map each crypto asset's bom-ref to the name of the library that provides it.

    CycloneDX expresses "this library implements this algorithm" in the ``dependencies``
    graph (``provides``), not on the component. Reading it back is what keeps a foreign
    CBOM's library attribution intact on import — without it the imported asset arrives
    with no library, and the CVE lookup and the acute-risk classification, which both key
    off the providing library, would silently have nothing to work with.
    """
    lib_names = {c.get("bom-ref"): c.get("name", "") for c in doc.get("components", [])
                 if c.get("type") == "library" and c.get("bom-ref")}
    out: dict[str, str] = {}
    for entry in doc.get("dependencies") or []:
        lib = lib_names.get(entry.get("ref"))
        if not lib:
            continue
        for ref in entry.get("provides") or []:
            out.setdefault(ref, lib)
    return out


def _import_cbom(doc: dict, path: str, kb: KnowledgeBase) -> list[Finding]:
    out: list[Finding] = []
    provided_by = _providing_libraries(doc)
    imported_libs: set[str] = set()
    for comp in doc.get("components", []):
        if comp.get("type") != "cryptographic-asset":
            continue
        name = comp.get("name") or ""
        if not name:
            continue
        at = _ASSET_TYPE.get((comp.get("cryptoProperties") or {}).get("assetType"),
                             AssetType.ALGORITHM)
        algo = _resolve(kb, name)
        library = provided_by.get(comp.get("bom-ref", ""))
        occ = (comp.get("evidence") or {}).get("occurrences") or [{}]
        for o in occ:
            out.append(Finding(
                raw=name, asset_type=at, algorithm=algo, library=library,
                location=Location(file=o.get("location") or path, line=o.get("line") or 0,
                                  snippet=(o.get("additionalContext") or "")[:160]),
                evidence=f"imported from CBOM '{path}'", detector="cbom-import",
                confidence=0.8, confidence_level="name-only"))
        if library:
            imported_libs.add(library)
    # carry the providing libraries over as their own assets, so the relationship survives
    # a round-trip (import -> export) instead of being flattened away
    for lib in sorted(imported_libs):
        out.append(Finding(
            raw=lib, asset_type=AssetType.LIBRARY, algorithm=None, library=lib,
            location=Location(file=path, line=0, symbol=lib),
            evidence=f"library '{lib}' imported from CBOM '{path}'",
            detector="cbom-import", confidence=0.8, confidence_level="name-only"))
    return out


def _import_manual(assets: list, path: str, kb: KnowledgeBase) -> list[Finding]:
    out: list[Finding] = []
    for a in assets:
        if not isinstance(a, dict):
            continue
        name = a.get("algorithm") or a.get("protocol") or a.get("name")
        if not name:
            continue
        at = AssetType.PROTOCOL if a.get("protocol") else AssetType.ALGORITHM
        algo = _resolve(kb, str(name))
        where = a.get("where") or a.get("system") or a.get("location") or "manual entry"
        note = a.get("note") or a.get("description") or ""
        out.append(Finding(
            raw=str(name), asset_type=at, algorithm=algo,
            location=Location(file=str(where), line=0,
                              snippet=(note or f"{algo.canonical} — {where}")[:160]),
            evidence=f"manual entry: {where}", detector="manual-entry",
            confidence=0.8, confidence_level="name-only"))
    return out


def import_assets(path: str, kb: KnowledgeBase, data: bytes) -> tuple[list[Finding], str]:
    """Parse `data` as a CycloneDX CBOM or a manual-asset file. Returns (findings, kind)
    where kind is 'imported' | 'manual' | '' (not a recognised assets file)."""
    try:
        doc = json.loads(data)
    except (ValueError, TypeError):
        return [], ""
    if isinstance(doc, dict) and doc.get("bomFormat") == "CycloneDX":
        return _import_cbom(doc, path, kb), "imported"
    assets = doc.get("assets") if isinstance(doc, dict) else (doc if isinstance(doc, list) else None)
    if isinstance(assets, list):
        return _import_manual(assets, path, kb), "manual"
    return [], ""
