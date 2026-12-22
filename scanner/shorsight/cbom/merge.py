"""Merge several CBOM documents into one combined inventory.

Components are merged by bom-ref (occurrences and properties unioned), so the
same algorithm seen in two repos / captures becomes one asset that lists both
sources. Used by `shorsight merge`; the web UI has an equivalent in JS.
"""
from __future__ import annotations

import copy
import uuid
from datetime import datetime, timezone

_NON_SECURITY = "crypto:nonSecurityUse"


def _union_props(into: list, extra: list) -> None:
    seen = {(p["name"], p["value"]) for p in into}
    for p in extra or []:
        if (p["name"], p["value"]) not in seen:
            seen.add((p["name"], p["value"]))
            into.append(p)


def _merge_component(dst: dict, src: dict) -> None:
    occ = dst.setdefault("evidence", {}).setdefault("occurrences", [])
    have = {(o.get("location"), o.get("line")) for o in occ}
    for o in (src.get("evidence", {}) or {}).get("occurrences", []):
        if (o.get("location"), o.get("line")) not in have:
            have.add((o.get("location"), o.get("line")))
            occ.append(o)
    dst.setdefault("properties", [])
    # "not security relevant" only holds for the merged asset if it holds on both sides
    if not all(any(p.get("name") == _NON_SECURITY for p in c.get("properties") or [])
               for c in (dst, src)):
        for c in (dst, src):
            c["properties"] = [p for p in c.get("properties") or [] if p.get("name") != _NON_SECURITY]
    _union_props(dst["properties"], src["properties"])
    _merge_algorithm((dst.get("cryptoProperties") or {}).get("algorithmProperties"),
                     (src.get("cryptoProperties") or {}).get("algorithmProperties"))
    if not dst.get("version") and src.get("version"):
        dst["version"] = src["version"]
    if not dst.get("purl") and src.get("purl"):
        dst["purl"] = src["purl"]


def _merge_algorithm(dst: dict | None, src: dict | None) -> None:
    """RSA may sign in one source and encrypt in the other: keep both functions, and call
    it a signature primitive only when both sides do."""
    if not dst or not src:
        return
    functions = {*dst.get("cryptoFunctions", []), *src.get("cryptoFunctions", [])}
    if functions:
        dst["cryptoFunctions"] = sorted(functions - {"unknown"}) or ["unknown"]
    if dst.get("primitive") == "signature" and src.get("primitive"):
        dst["primitive"] = src["primitive"]


MERGED_ROOT = "target/inventory"


def _merge_dependencies(graphs: list[list], component_refs: set) -> list[dict]:
    """Union the dependency graphs of several CBOMs under one root.

    Each input document is rooted at its own ``target/…`` node (its metadata.component).
    The merged document has a single new root, so the old roots' edges are collapsed into
    it and the old root nodes are dropped — otherwise they would dangle, referencing a
    component that no longer exists. Edges to refs that are not among the merged
    components are dropped for the same reason.
    """
    nodes: dict[str, dict[str, list]] = {}

    def node(ref: str) -> dict:
        return nodes.setdefault(ref, {"dependsOn": [], "provides": []})

    def extend(bucket: list, values) -> None:
        for v in values or []:
            if v in component_refs and v not in bucket:
                bucket.append(v)

    for graph in graphs:
        for entry in graph or []:
            ref = entry.get("ref")
            if not ref:
                continue
            target = node(MERGED_ROOT if ref.startswith("target/") else ref)
            extend(target["dependsOn"], entry.get("dependsOn"))
            extend(target["provides"], entry.get("provides"))

    # every merged component is a node, so "no dependencies" stays distinguishable
    # from "dependencies unknown"
    for ref in component_refs:
        node(ref)
    if not nodes.get(MERGED_ROOT, {}).get("dependsOn"):
        nodes.pop(MERGED_ROOT, None)

    out = []
    for ref in sorted(nodes):
        entry: dict = {"ref": ref}
        if nodes[ref]["dependsOn"]:
            entry["dependsOn"] = sorted(nodes[ref]["dependsOn"])
        if nodes[ref]["provides"]:
            entry["provides"] = sorted(nodes[ref]["provides"])
        out.append(entry)
    return out


def merge_cboms(cboms: list[dict]) -> dict:
    components: dict[str, dict] = {}
    vulns: dict[str, dict] = {}
    meta_props: list = []
    graphs: list[list] = []

    for cbom in copy.deepcopy(cboms):            # the inputs stay as they are
        for comp in cbom.get("components", []):
            ref = comp.get("bom-ref") or comp.get("name")
            if ref in components:
                _merge_component(components[ref], comp)
            else:
                components[ref] = comp
        for v in cbom.get("vulnerabilities", []):
            existing = vulns.get(v["id"])
            if existing is None:
                vulns[v["id"]] = v
            else:
                # a "not affected" verdict from one side must not hide the other side's CVE
                if existing.get("analysis") != v.get("analysis"):
                    existing.pop("analysis", None)
                refs = {a.get("ref") for a in existing.get("affects", [])}
                for a in v.get("affects", []):
                    if a.get("ref") not in refs:
                        existing.setdefault("affects", []).append(a)
        graphs.append(cbom.get("dependencies") or [])
        _union_props(meta_props, (cbom.get("metadata", {}) or {}).get("properties", []))

    sources = sorted({p["value"] for p in meta_props if p["name"] == "crypto:source"})
    dependencies = _merge_dependencies(graphs, set(components)) if any(graphs) else []
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {"components": [{"type": "application", "name": "shorsight"}]},
            "component": {"type": "application", "bom-ref": MERGED_ROOT,
                          "name": f"inventory ({len(sources)} sources)"
                          if sources else "inventory"},
            "properties": meta_props,
        },
        "components": list(components.values()),
        **({"dependencies": dependencies} if dependencies else {}),
        **({"vulnerabilities": list(vulns.values())} if vulns else {}),
    }
