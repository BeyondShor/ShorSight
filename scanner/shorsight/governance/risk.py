"""Mosca-based risk analysis over the inventory.

Three buckets:
  * acute    — classically weak/broken (broken *now*, regardless of quantum).
  * quantum  — classically secure but quantum-unsafe/unknown; plus all manual
               unknowns (OT/IoT etc.) which always land here.
  * none     — quantum-safe and classically secure.

Mosca's inequality `X + Y > Z` decides urgency for the quantum bucket, per asset
(= source). X = data confidentiality shelf-life, Y = migration time, Z = year a
cryptographically relevant quantum computer (CRQC) arrives. For signatures, X is
irrelevant (no retroactive forgery via harvest-now-decrypt-later) — urgency is
`Y > years_until_CRQC` instead.

Two CRQC horizons are used because the roles differ in urgency:
  * confidentiality / key agreement -> ``crqcYear`` (BSI TR-02102: ~2035); harvest-now
    already forces early migration.
  * signatures -> ``crqcYearSignatures`` (Cloudflare, after Google's 2029 target: ~2030), the earliest credible
    CRQC, since a signature's forgery window opens exactly when the CRQC arrives.
    Source: https://blog.cloudflare.com/post-quantum-roadmap/
"""
from __future__ import annotations

from datetime import date

from . import inventory
from .config import SECURITY_OBJECTIVES

_SIGNATURE = {"signature"}
_CRIT_RANK = {"high": 3, "medium": 2, "low": 1, "unknown": 0}

# --- BSI-200-3-inspired impact / risk model ------------------------------------------
# Which security objectives a crypto asset actually serves, by primitive.
# The asset's human-set objective value(s) for these drive the impact of the tuple.
_ROLE_OBJECTIVES = {
    "block-cipher": {"confidentiality"},
    "stream-cipher": {"confidentiality"},
    "pke": {"confidentiality"},
    "key-agree": {"confidentiality"},
    "kem": {"confidentiality"},
    "kdf": {"confidentiality"},
    "ae": {"confidentiality", "integrity", "authenticity"},        # AEAD
    "signature": {"integrity", "authenticity", "nonRepudiation"},
    "mac": {"integrity", "authenticity"},
    "hash": {"integrity"},
    "protocol": {"confidentiality", "integrity", "authenticity"},  # secure channel
}
# Provisional impact (1–4) from business criticality, until a human sets the objectives.
_CRIT_IMPACT = {"high": 3, "medium": 2, "low": 1, "unknown": 2}

# Qualitative risk matrix, BSI-200-3 style: _BSI[impact-1][urgency-1] -> category.
# Rows = impact (1 negligible … 4 existence-threatening); cols = urgency (1…4).
_BSI = [
    ["low", "low", "low", "medium"],                    # impact 1
    ["low", "medium", "medium", "high"],                # impact 2
    ["medium", "medium", "high", "very high"],          # impact 3
    ["high", "high", "very high", "very high"],         # impact 4
]
_CAT_RANK = {"low": 1, "medium": 2, "high": 3, "very high": 4}
_ALL_TREATMENTS = ["avoid", "reduce", "transfer", "accept"]


def _objectives_for(primitive: str) -> set:
    """Security objectives a primitive serves; unknown primitives conservatively serve all."""
    return _ROLE_OBJECTIVES.get(primitive) or set(SECURITY_OBJECTIVES)


def _impact(config, label: str, served: set):
    """Impact level (1–4) of a tuple + state. Confirmed once the human has set all four
    security objectives *and* the economic damage for the asset; else provisional from criticality.

    impact = max( max(role-relevant security objectives) , economic damage )."""
    objs = config.security_objectives(label)
    econ = config.economic_damage(label)
    if len(objs) == len(SECURITY_OBJECTIVES) and econ is not None:
        relevant = [objs[k] for k in served if k in objs] or list(objs.values())
        return max(max(relevant), econ), "confirmed"
    crit = config.asset(label).get("criticality", "unknown")
    return _CRIT_IMPACT.get(crit, 2), "provisional"


def _risk_category(urgency: int, impact: int):
    cat = _BSI[impact - 1][urgency - 1]
    return cat, _CAT_RANK[cat]


def _acute_urgency(classical: str, cve: str) -> int:
    """Classical exploitability *now*, on the full 1–4 scale: the worse of the algorithm's
    classical status (broken=4, weak=3) and its library CVE severity
    (critical=4, high=3, medium=2, low=1)."""
    cls = {"broken": 4, "weak": 3}.get(classical, 0)
    sev = {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(cve, 0)
    return max(cls, sev, 1)


def _quantum_urgency(urgent: bool, buffer: int) -> int:
    """Mosca slack -> urgency band. `buffer` = years of headroom before X+Y reaches Z."""
    if urgent:
        return 4                       # X+Y > Z — overdue / act now
    if buffer <= 2:
        return 3
    if buffer <= 5:
        return 2
    return 1


def _allowed_treatments(impact_level: int) -> list:
    """At the highest impact (existence-threatening), risk transfer & acceptance are barred —
    only avoidance or reduction remain."""
    return ["avoid", "reduce"] if impact_level >= 4 else list(_ALL_TREATMENTS)


def _matrix_cells(tuples: list) -> list:
    """The 16 cells of a 4×4 (impact × urgency) matrix, each with its members + BSI category."""
    cells = []
    for imp in (4, 3, 2, 1):                     # highest impact first (top row on render)
        for urg in (1, 2, 3, 4):
            cat, rank = _risk_category(urg, imp)
            members = [t for t in tuples if t["urgency"] == urg and t["impactLevel"] == imp]
            cells.append({"urgency": urg, "impact": imp, "category": cat,
                          "categoryRank": rank, "count": len(members), "tuples": members})
    return cells


def _category(classical: str, quantum: str, cve: str = "unknown") -> str:
    if classical in ("broken", "weak") or cve in ("critical", "high"):
        return "acute"       # broken/weak now, or a serious (critical/high) library CVE
    if quantum in ("unsafe", "unknown") and classical in ("secure", "unknown"):
        return "quantum"      # classically ok but quantum-threatened (or precautionary unknown)
    if cve in ("medium", "low"):
        return "acute"        # classically secure & quantum-safe, but a minor library CVE
    return "none"             # quantum-safe and classically secure


def _priority(category: str, urgent: bool) -> int:
    if category == "acute":
        return 0
    if category == "quantum":
        return 1 if urgent else 2
    return 3


def _deadline(category: str, is_sig: bool, year: int, z: int, z_sig: int, y: int):
    """Explicit remediation deadline implied by the Mosca analysis.

    Returns (completeBy, startBy). `completeBy` = the year migration must be finished;
    `startBy` = completeBy - migration time. Acute items are already broken -> now.
    """
    if category == "acute":
        return year, year
    if category == "quantum":
        complete = z_sig if is_sig else z          # signatures race the earliest CRQC
        return complete, max(year, complete - y)
    return None, None                              # quantum-safe -> no deadline


def _cve_caveat(a: dict) -> str:
    libs = ", ".join(a["libraries"]) or "the providing library"
    return (f"Flagged acute because a {a['cveSeverity']}-severity CVE was reported against "
            f"{libs} — not because of the algorithm itself. This is a library-level signal: "
            f"open the linked CVE and check whether your version and usage are actually "
            f"affected before acting.")


def _summary(a: dict, category: str) -> str:
    if category == "acute":
        broken = a["classical"] in ("broken", "weak")
        if broken:
            base = ("Broken with today's computers — replace immediately."
                    if a["classical"] == "broken"
                    else "Weak with today's computers — should be replaced.")
        else:
            base = _cve_caveat(a)
        extra = []
        if a["cwes"]:
            extra.append(f"Weaknesses: {', '.join(a['cwes'])} (see linked CWE).")
        if broken and a["cveSeverity"] in ("critical", "high"):
            extra.append(_cve_caveat(a))
        return " ".join([base, *extra])
    if category == "quantum":
        if a["quantum"] == "unsafe":
            return "Secure today, but a future quantum computer (Shor's algorithm) can break it."
        return "Quantum resistance unknown — treated as at-risk as a precaution."
    return "Quantum-safe and secure today — no action needed."


def analyze(cbom: dict, config) -> dict:
    year = date.today().year
    z = int(config.risk.get("crqcYear", 2035))                       # confidentiality (BSI ~2035)
    z_sig = int(config.risk.get("crqcYearSignatures", 2030))         # signatures (Cloudflare after Google's 2029 target: ~2030)
    y = int(config.risk.get("migrationYears", 3))
    window = max(0, z - year)                       # years until CRQC (confidentiality)
    window_sig = max(0, z_sig - year)               # years until CRQC (signatures)

    assets: dict[str, dict] = {}

    def asset(label: str, kind: str = "source") -> dict:
        if label not in assets:
            cfg_a = config.asset(label)
            assets[label] = {"asset": label, "kind": kind,
                             "shelfLifeYears": config.shelf_life(label),
                             "criticality": cfg_a.get("criticality", "unknown"),
                             # QER governance fields (Zelenovic quantum exposure register):
                             "owner": cfg_a.get("owner", ""),            # asset owner (RACI)
                             "riskOwner": cfg_a.get("riskOwner", ""),    # accountable for the risk decision
                             "dataClassification": cfg_a.get("dataClassification", ""),
                             "acute": 0, "quantum": 0, "none": 0, "urgent": False, "verdicts": [],
                             "deadlineYear": None}
        return assets[label]

    for s in inventory.sources(cbom):
        asset(s["label"], s["kind"])

    items = []
    matrix_tuples: dict[str, list] = {"acute": [], "quantum": []}   # (algorithm × asset) risk objects
    for a in inventory.crypto_assets(cbom):
        category = _category(a["classical"], a["quantum"], a.get("cveSeverity", "unknown"))
        is_sig = a["primitive"] in _SIGNATURE
        served = _objectives_for(a["primitive"])
        srcs = a["sources"] or []
        comp_cfg = config.component(a["canonical"])
        urgent_any, mosca = False, ""
        for label in (srcs or [None]):
            x = config.shelf_life(label) if label else int(config.risk["defaultShelfLifeYears"])
            y_a = config.migration_years(label) if label is not None else y     # Mosca Y (per-asset)
            urgent, buffer = False, None
            if category == "quantum":
                if is_sig:
                    urgent = y_a > window_sig
                    buffer = window_sig - y_a
                    mosca = (f"Signatures can't be forged retroactively, but this must be replaced "
                             f"before a CRQC arrives — projected ~{z_sig} (~{window_sig}y away, "
                             f"Cloudflare's estimate after Google's 2029 target; BSI TR-02102 horizon ~{z}); "
                             f"migration takes ~{y_a}y. "
                             f"{y_a} > {window_sig} → migrate now." if urgent else
                             f"Signatures can't be forged retroactively; replace before a CRQC "
                             f"(~{z_sig}, Cloudflare after Google's 2029 target; BSI TR-02102 ~{z}); "
                             f"migration ~{y_a}y. "
                             f"{y_a} ≤ {window_sig} → plan the migration.")
                else:
                    buffer = window - (x + y_a)
                    if (x + y_a) > window:
                        urgent = True
                        mosca = (f"Protects data that must stay secret ~{x}y; migration ~{y_a}y; a quantum "
                                 f"computer is assumed by {z} (~{window}y away). {x}+{y_a}={x + y_a} > {window} "
                                 f"→ data captured now could be decrypted later — migrate now.")
                    else:
                        mosca = (f"Protects data ~{x}y; migration ~{y_a}y vs ~{window}y until {z}. "
                                 f"{x}+{y_a}={x + y_a} ≤ {window} → there is time; plan the migration.")
                urgent_any = urgent_any or urgent
            if label is not None:
                st = asset(label)
                st[category] += 1
                st["urgent"] = st["urgent"] or (category == "quantum" and urgent)
                st["verdicts"].append(f"{a['canonical']} [{category}"
                                      f"{' · urgent' if (category == 'quantum' and urgent) else ''}]")
                complete, _start = _deadline(category, is_sig, year, z, z_sig, y_a)
                if complete is not None:
                    st["deadlineYear"] = (complete if st["deadlineYear"] is None
                                          else min(st["deadlineYear"], complete))
                if category in ("acute", "quantum"):    # place the tuple in its risk matrix
                    impact_level, impact_state = _impact(config, label, served)
                    urg = (_acute_urgency(a["classical"], a.get("cveSeverity", "unknown"))
                           if category == "acute"
                           else _quantum_urgency(urgent, buffer if buffer is not None else 99))
                    cat_bsi, rank = _risk_category(urg, impact_level)
                    treat = config.treatment(label, a["canonical"])
                    matrix_tuples[category].append({
                        "component": a["canonical"], "asset": label,
                        "role": "signature" if is_sig else "confidentiality",
                        "primitive": a["primitive"], "urgency": urg,
                        "impactLevel": impact_level, "impactState": impact_state,
                        "category": cat_bsi, "categoryRank": rank,
                        "allowedTreatments": _allowed_treatments(impact_level),
                        "treatment": treat.get("option", ""),
                        "treatmentNote": treat.get("note", ""),
                        # decision defaults to the asset's risk owner (RACI), unless overridden
                        "decidedBy": treat.get("decidedBy") or config.asset(label).get("riskOwner", ""),
                        "migrationStatus": comp_cfg.get("migrationStatus", "not-started"),
                        "vendorDependency": bool(comp_cfg.get("vendorDependency", False)),
                        "quantum": a["quantum"], "classical": a["classical"],
                    })
        complete, start_by = _deadline(category, is_sig, year, z, z_sig, y)
        items.append({
            "component": a["canonical"], "name": a["name"], "primitive": a["primitive"],
            "category": category, "role": "signature" if is_sig else "confidentiality",
            "quantum": a["quantum"], "classical": a["classical"], "sources": srcs,
            "cves": a.get("cves", []), "cwes": a["cwes"],
            "urgent": urgent_any, "priority": _priority(category, urgent_any),
            "summary": _summary(a, category), "mosca": mosca,
            "deadlineYear": complete, "startByYear": start_by,
            # manual MV-CBOM overlay (governance.json `components`)
            "migrationStatus": comp_cfg.get("migrationStatus", "not-started"),
            "vendorDependency": bool(comp_cfg.get("vendorDependency", False)),
        })

    unknowns = []
    for u in config.unknowns:
        label = u.get("asset") or "unknown"
        st = asset(label, "unknown")
        x = config.shelf_life(label)
        y_a = config.migration_years(label)
        urgent = (x + y_a) > window
        buffer = window - (x + y_a)
        st["quantum"] += 1
        st["urgent"] = st["urgent"] or urgent
        st["deadlineYear"] = z if st["deadlineYear"] is None else min(st["deadlineYear"], z)
        label_txt = u.get("label", "") or label
        impact_level, impact_state = _impact(config, label, set(SECURITY_OBJECTIVES))
        urg = _quantum_urgency(urgent, buffer)
        cat_bsi, rank = _risk_category(urg, impact_level)
        treat = config.treatment(label, label_txt)
        matrix_tuples["quantum"].append({
            "component": label_txt, "asset": label, "role": "confidentiality",
            "primitive": "unknown", "urgency": urg,
            "impactLevel": impact_level, "impactState": impact_state,
            "category": cat_bsi, "categoryRank": rank,
            "allowedTreatments": _allowed_treatments(impact_level),
            "treatment": treat.get("option", ""), "treatmentNote": treat.get("note", ""),
            "decidedBy": treat.get("decidedBy") or config.asset(label).get("riskOwner", ""),
            "migrationStatus": "not-started",
            "vendorDependency": False, "quantum": "unknown", "classical": "unknown",
        })
        unknowns.append({
            "label": u.get("label", ""), "info": u.get("info", ""), "asset": label,
            "category": "quantum", "urgent": urgent,
            "summary": "Manually declared unknown (e.g. OT/IoT) — placed in quantum risk as a precaution.",
            "mosca": (f"Assumed to protect data ~{x}y; migration ~{y_a}y vs ~{window}y until {z}."
                      + (" Migrate now." if urgent else " Plan the migration.")),
        })

    # finalize the per-asset human-in-the-loop impact state
    for st in assets.values():
        label = st["asset"]
        objs = config.security_objectives(label)
        econ = config.economic_damage(label)
        st["securityObjectives"] = objs
        st["economicDamage"] = econ
        st["migrationYears"] = config.migration_years(label)
        st["impactState"] = ("confirmed" if len(objs) == len(SECURITY_OBJECTIVES)
                             and econ is not None else "provisional")

    buckets = {
        "acute": sum(1 for i in items if i["category"] == "acute"),
        "quantum": sum(1 for i in items if i["category"] == "quantum") + len(unknowns),
        "none": sum(1 for i in items if i["category"] == "none"),
    }
    return {
        "params": {"crqcYear": z, "crqcYearSignatures": z_sig, "migrationYears": y,
                   "yearsUntilCrqc": window, "yearsUntilCrqcSignatures": window_sig,
                   "defaultShelfLifeYears": int(config.risk["defaultShelfLifeYears"])},
        "buckets": buckets,
        "items": sorted(items, key=lambda i: (i["priority"], i["component"])),
        # order: urgent first, then by business criticality, then acute count
        "assets": sorted(assets.values(),
                         key=lambda s: (0 if s["urgent"] else 1,
                                        -_CRIT_RANK.get(s["criticality"], 0),
                                        -s["acute"], s["asset"])),
        "unknowns": unknowns,
        # BSI-200-3-style risk matrices (impact × urgency), one per threat regime
        "riskMatrix": {
            "axes": {
                "impact": ["negligible", "limited", "substantial", "existential"],
                "urgencyAcute": ["low", "medium", "high", "critical"],
                "urgencyQuantum": ["watch", "mid-term", "urgent", "overdue"],
                "category": ["low", "medium", "high", "very high"],
            },
            "acute": {"cells": _matrix_cells(matrix_tuples["acute"])},
            "quantum": {"cells": _matrix_cells(matrix_tuples["quantum"])},
        },
    }
