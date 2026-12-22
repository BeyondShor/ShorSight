"""Read the governance overlay back out of an enriched CBOM — the inverse of :mod:`enrich`.

Stamping the manual record into the document is only half of the promise. Without a reader
the enriched CBOM is write-only: loaded on its own it would fall back to provisional impacts
and maturity level 0, exactly as if nothing had ever been filled in. That makes the exported
document a report rather than a record, and it breaks the case the export exists for —
handing one file to someone who does not have the `governance.json`.

This module extracts what :func:`shorsight.governance.enrich.enrich_cbom` wrote and merges
it *underneath* an explicit configuration: anything the caller supplied wins, and the
document only fills the gaps. That order matters, because the `governance.json` beside you
is the live working copy while the document carries the state as of its export.
"""
from __future__ import annotations

import copy
import json

from .config import GovernanceConfig, treatment_key

_RISK_KEYS = ("crqcYear", "crqcYearSignatures", "crqcYearLate", "migrationYears", "defaultShelfLifeYears")


def _meta(cbom: dict, name: str) -> list:
    """Every JSON-valued metadata property with this name, parsed; malformed ones dropped."""
    out = []
    for p in ((cbom.get("metadata") or {}).get("properties") or []):
        if p.get("name") != name:
            continue
        try:
            out.append(json.loads(p.get("value") or ""))
        except (ValueError, TypeError):
            continue          # a hand-edited document must not crash the read path
    return out


def overlay_from_cbom(cbom: dict) -> dict:
    """The governance sections carried by `cbom`, as a plain `governance.json` fragment.

    Returns only what the document actually holds — an un-enriched CBOM yields ``{}``."""
    out: dict = {}

    assets: dict = {}
    for gov in _meta(cbom, "crypto:sourceGovernance"):
        if not isinstance(gov, dict):
            continue
        label = gov.get("label")
        if not label:
            continue
        assets[label] = {k: v for k, v in gov.items() if k != "label"}
    if assets:
        out["assets"] = assets

    components: dict = {}
    treatments: dict = {}
    for c in (cbom.get("components") or []):
        if c.get("type") != "cryptographic-asset":
            continue
        name = c.get("name") or ""
        props = c.get("properties") or []
        entry = {}
        for p in props:
            if p.get("name") == "crypto:migrationStatus":
                entry["migrationStatus"] = p.get("value")
            elif p.get("name") == "crypto:vendorDependency":
                entry["vendorDependency"] = str(p.get("value")).lower() == "true"
            elif p.get("name") == "crypto:riskTreatment":
                try:
                    t = json.loads(p.get("value") or "")
                except (ValueError, TypeError):
                    continue
                if isinstance(t, dict) and t.get("asset") and t.get("option"):
                    treatments[treatment_key(t["asset"], name)] = {
                        "option": t["option"], "note": t.get("note", ""),
                        "decidedBy": t.get("decidedBy", "")}
        if entry:
            components[name] = entry
    if components:
        out["components"] = components
    if treatments:
        out["treatments"] = treatments

    camm = _meta(cbom, "crypto:cammAssessment")
    if camm and isinstance(camm[0], dict) and isinstance(camm[0].get("answers"), dict):
        out["camm"] = camm[0]["answers"]

    params = _meta(cbom, "crypto:riskParameters")
    if params and isinstance(params[0], dict):
        risk = {k: params[0][k] for k in _RISK_KEYS if k in params[0]}
        if risk:
            out["risk"] = risk

    return out


def absorb(cbom: dict, config: GovernanceConfig) -> GovernanceConfig:
    """`config` with the document's own governance filling whatever it does not state.

    Never mutates the caller's config, and never overrides a value it already carries —
    an explicit `governance.json` is the working copy and must win."""
    overlay = overlay_from_cbom(cbom)
    if not overlay:
        return config

    data = copy.deepcopy(config.to_dict())
    explicit_risk = getattr(config, "explicit_risk", set())

    for label, values in (overlay.get("assets") or {}).items():
        target = data.setdefault("assets", {}).setdefault(label, {})
        for k, v in values.items():
            target.setdefault(k, v)

    for name, values in (overlay.get("components") or {}).items():
        target = data.setdefault("components", {}).setdefault(name, {})
        for k, v in values.items():
            target.setdefault(k, v)

    for key, value in (overlay.get("treatments") or {}).items():
        data.setdefault("treatments", {}).setdefault(key, value)

    for req, answer in (overlay.get("camm") or {}).items():
        data.setdefault("camm", {}).setdefault(req, answer)

    # Risk parameters always have a value (the defaults), so "already set" cannot be read
    # off the merged dict — only a key the caller *stated* may override the document.
    for k, v in (overlay.get("risk") or {}).items():
        if k not in explicit_risk:
            data.setdefault("risk", {})[k] = v

    return GovernanceConfig.from_dict(data)
