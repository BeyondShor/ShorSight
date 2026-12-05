"""CAMM crypto-agility maturity evaluation.

A few requirements are auto-evidenced from the inventory/policy (1.4 inventory,
1.0 system knowledge, 3.0 policies); all others are answered manually in
`governance.json` (`camm` section). Maturity = highest level whose requirements
(and all lower levels') are fully met (staged model).
"""
from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources

from . import inventory


@lru_cache(maxsize=1)
def _catalog() -> dict:
    return json.loads(resources.files("shorsight.knowledge.data")
                      .joinpath("camm_requirements.json").read_text("utf-8"))


def level_names() -> dict:
    """CAMM's maturity level names, keyed by level number (0-4)."""
    return {int(k): v for k, v in _catalog()["levels"].items()}


def _auto_status(key: str, cbom: dict, config) -> str | None:
    if not key:
        return None
    assets = inventory.crypto_assets(cbom)
    if key == "inventory":
        return "met" if assets else "no"
    if key == "system_knowledge":
        return "partial" if (assets or inventory.sources(cbom)) else "no"
    if key == "policy":
        # a policy is specified in governance.json; full compliance/enforcement is organizational
        pol = config.policy
        return "partial" if (pol.get("allowed") or pol.get("disallowed")) else "no"
    if key == "algorithm_ids":
        # R21: the inventory assigns every asset a unique canonical id; OID coverage is
        # strong evidence of unambiguous identifiability. Negotiation-level ids stay manual.
        algos = [a for a in assets if a["assetType"] == "algorithm"]
        if not algos:
            return "no"
        with_oid = sum(1 for a in algos if a.get("oid"))
        return "met" if with_oid >= max(1, len(algos) // 2) else "partial"
    if key == "algorithm_exclusion":
        # R23: a disallow-list defines which algorithms are excluded; enforcement is manual
        return "partial" if config.policy.get("disallowed") else "no"
    if key == "security":
        # R35: cross-referenced CVE/CWE + classical status. Broken/weak or high/critical CVE
        # => clearly not met; otherwise a clean signal, but a full audit remains manual.
        if not assets:
            return "no"
        insecure = any(a["classical"] in ("broken", "weak")
                       or a.get("cveSeverity") in ("critical", "high") for a in assets)
        return "no" if insecure else "partial"
    return None


def evaluate(cbom: dict, config) -> dict:
    cat = _catalog()
    answers = config.camm or {}
    reqs = []
    for r in cat["requirements"]:
        manual = answers.get(r["id"], {}) or {}
        auto = _auto_status(r.get("autoEvidence"), cbom, config)
        if manual.get("status"):
            status, note, is_auto = manual["status"], manual.get("note", ""), False
        elif auto:
            status, note, is_auto = auto, "auto-evidenced from inventory/policy", True
        else:
            status, note, is_auto = "no", "", False
        reqs.append({"id": r["id"], "level": r["level"], "category": r["category"],
                     "name": r["name"], "description": r["description"],
                     "problem": r.get("problem", ""), "acceptance": r.get("acceptance", ""),
                     "example": r.get("example", ""),
                     "status": status, "auto": is_auto, "note": note})

    def level_met(level: int) -> bool:
        rs = [x for x in reqs if x["level"] == level]
        return bool(rs) and all(x["status"] == "met" for x in rs)

    level = 0
    for lvl in (1, 2, 3, 4):
        if level_met(lvl):
            level = lvl
        else:
            break

    categories = {}
    for c in ("K", "P", "S"):
        rs = [x for x in reqs if x["category"] == c]
        categories[c] = {"met": sum(1 for x in rs if x["status"] == "met"), "total": len(rs)}

    next_level = level + 1 if level < 4 else None
    gaps = [x for x in reqs if next_level and x["level"] == next_level and x["status"] != "met"]
    return {
        "level": level,
        "levelName": cat["levels"][str(level)],
        "nextLevel": next_level,
        "categories": categories,
        "requirements": reqs,
        "gaps": gaps,
        "metCount": sum(1 for x in reqs if x["status"] == "met"),
        "total": len(reqs),
    }
