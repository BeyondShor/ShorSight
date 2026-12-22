"""Stamp the manual governance overlay onto a CBOM so the *exported document* is a
complete MV-CBOM record.

The raw scan CBOM is pure discovery (no business context). The manual MV-CBOM fields
(owner, data classification, migration status, vendor dependency — migrationframework p.62)
live in ``governance.json``. This module writes them back into the CBOM's crypto-asset
components (and a per-source registry in ``metadata``) as namespaced ``crypto:`` properties,
so the file stays CycloneDX-1.7-valid while carrying every field the literature requires.
"""
from __future__ import annotations

import copy
import json


def _get(props: list, name: str):
    return [p["value"] for p in props if p.get("name") == name]


def enrich_cbom(cbom: dict, config) -> dict:
    """Return a copy of `cbom` with the governance.json overlay stamped in. Idempotent:
    an already-present property is never duplicated."""
    doc = copy.deepcopy(cbom)

    for c in doc.get("components", []) or []:
        if c.get("type") != "cryptographic-asset":
            continue
        props = c.setdefault("properties", [])
        have = {p.get("name") for p in props}

        def add(name: str, value, props: list = props, have: set = have) -> None:
            if value not in (None, "", []) and name not in have:
                props.append({"name": name, "value": str(value)})
                have.add(name)

        # per-component MV-CBOM fields (governance.json `components`)
        comp = config.component(c.get("name", ""))
        add("crypto:migrationStatus", comp.get("migrationStatus"))
        if comp.get("vendorDependency") is not None:
            add("crypto:vendorDependency", str(bool(comp.get("vendorDependency"))).lower())

        # owner + data classification derived from the component's source(s)
        srcs = _get(props, "crypto:source")
        owners, classes = [], []
        for s in srcs:
            a = config.asset(s)
            if a.get("owner") and a["owner"] not in owners:
                owners.append(a["owner"])
            if a.get("dataClassification") and a["dataClassification"] not in classes:
                classes.append(a["dataClassification"])
        add("crypto:owner", ", ".join(owners))
        add("crypto:dataClassification", ", ".join(classes))

        # the risk treatments recorded for this component, one per source it appears in
        for src in srcs:
            t = config.treatment(src, c.get("name", ""))
            if not t.get("option"):
                continue
            # the decider falls back to the source's risk owner, exactly as risk.py
            # resolves it — otherwise the exported record would show nobody accountable
            decided_by = t.get("decidedBy") or config.asset(src).get("riskOwner", "")
            payload = json.dumps({"asset": src, "option": t["option"],
                                  "note": t.get("note", ""),
                                  "decidedBy": decided_by}, ensure_ascii=False)
            if payload not in _get(props, "crypto:riskTreatment"):
                props.append({"name": "crypto:riskTreatment", "value": payload})

    # per-source governance registry in metadata. Carries the full manual risk record —
    # ownership, the Mosca inputs (X/Y) and the human-set impact drivers — so the exported
    # CBOM can be re-evaluated on its own, without the governance.json beside it.
    meta_props = doc.setdefault("metadata", {}).setdefault("properties", [])
    existing = {p["value"] for p in meta_props if p.get("name") == "crypto:sourceGovernance"}
    # Only sources this document actually contains (plus hand-declared unknowns). A
    # governance.json may cover several inventories, and `policy init` seeds a documented
    # example entry — neither belongs in *this* CBOM's record as if it were a real source.
    from . import inventory
    known = {s["label"] for s in inventory.sources(doc)}
    known |= {u.get("asset") for u in (config.unknowns or []) if u.get("asset")}
    for label, a in (config.assets or {}).items():
        if label not in known:
            continue
        gov = {k: a[k] for k in ("owner", "riskOwner", "dataClassification", "criticality",
                                 "shelfLifeYears", "migrationYears", "economicDamage")
               if a.get(k) not in (None, "")}
        objectives = config.security_objectives(label)
        if objectives:
            gov["securityObjectives"] = objectives
        if not gov:
            continue
        gov["label"] = label
        payload = json.dumps(gov, ensure_ascii=False)
        if payload not in existing:
            meta_props.append({"name": "crypto:sourceGovernance", "value": payload})

    _add_meta(meta_props, "crypto:riskParameters",
              {k: config.risk[k] for k in ("crqcYear", "crqcYearSignatures", "crqcYearLate",
                                           "migrationYears", "defaultShelfLifeYears")
               if k in config.risk})
    # the CAMM assessment is organisation-level, not per-component: it belongs in metadata
    if config.camm:
        _add_meta(meta_props, "crypto:cammAssessment",
                  {"answers": config.camm, "level": _camm_level(doc, config)})
    return doc


def _add_meta(meta_props: list, name: str, payload: dict) -> None:
    """Add a single JSON-valued metadata property, replacing any earlier one of that name.

    Unlike the per-source registry (which is a list of entries), these are singletons: a
    second enrich pass must update them, not append a stale duplicate."""
    if not payload:
        return
    value = json.dumps(payload, ensure_ascii=False)
    for p in meta_props:
        if p.get("name") == name:
            p["value"] = value
            return
    meta_props.append({"name": name, "value": value})


def _camm_level(cbom: dict, config) -> int:
    from .camm import evaluate
    return evaluate(cbom, config)["level"]
