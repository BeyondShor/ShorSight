"""Mosca-based risk analysis over the inventory.

Three buckets:
  * acute    — classically weak/broken algorithms, and libraries with an open CVE. The two
               are separate risk objects: a CVE in OpenSSL is a reason to patch OpenSSL, not
               to replace SHA-256.
  * quantum  — classically secure but quantum-unsafe/unknown; plus all manual
               unknowns (OT/IoT etc.) which always land here.
  * none     — quantum-safe and classically secure.

Mosca's inequality `X + Y > Z` decides urgency for the quantum bucket, per asset
(= source). X = data confidentiality shelf-life, Y = migration time, Z = year a
cryptographically relevant quantum computer (CRQC) arrives. For signatures and hashes X is
irrelevant (no retroactive forgery), so urgency is `Y > years_until_CRQC` instead.

Nobody knows Z. Three horizons span what is considered credible, and every verdict states
the *tipping year* (today + X + Y): it is urgent if the CRQC arrives before that year.
  * ``crqcYearSignatures`` 2030 — Cloudflare, after Google's 2029 target; the planning date
    for signatures, since their forgery window opens exactly when the CRQC arrives.
    Source: https://blog.cloudflare.com/post-quantum-roadmap/
  * ``crqcYear`` 2035 — the planning date for confidentiality (horizon of BSI TR-02102).
  * ``crqcYearLate`` 2040 — the BSI expects a CRQC to be likely within 15 years of 2025
    (Status of quantum computer development, version 2.2).
"""
from __future__ import annotations

from datetime import date

from . import inventory
from .compliance import policy_until
from .config import SECURITY_OBJECTIVES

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

# Risk matrix of BSI-Standard 200-3 (figure 3): _BSI[impact-1][urgency-1] -> category.
# Rows = impact (1 negligible … 4 existence-threatening); cols = urgency (1…4), which
# stands in for the standard's frequency of occurrence.
_BSI = [
    ["low", "low", "low", "low"],                       # impact 1
    ["low", "low", "medium", "high"],                   # impact 2
    ["medium", "medium", "high", "very high"],          # impact 3
    ["medium", "high", "very high", "very high"],       # impact 4
]
_CAT_RANK = {"low": 1, "medium": 2, "high": 3, "very high": 4}
_ALL_TREATMENTS = ["avoid", "reduce", "transfer", "accept"]
# at the network: whoever records this traffic today can decrypt it later
_EXPOSED_KINDS = {"endpoint", "network"}
# migration states that take the quantum threat off a classical algorithm still in the scan
_MITIGATED = {"hybrid": "it only runs together with a post-quantum algorithm",
              "not-applicable": "it needs no migration"}


def _objectives_for(primitive: str, role: str = "") -> set:
    """Security objectives a primitive serves; unknown primitives conservatively serve all."""
    if role == "signature":                    # RSA that only signs protects no secrets
        primitive = "signature"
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


def _acute_urgency(classical: str, cve: str = "") -> int:
    """Classical exploitability *now*, on the 1–4 scale: an algorithm's status (broken=4,
    weak=3) or a library's worst CVE (critical=4, high=3, medium=2, low=1; unrated=2)."""
    status = {"broken": 4, "weak": 3}.get(classical, 0)
    return max(status, {"critical": 4, "high": 3, "medium": 2, "unknown": 2}.get(cve, 0), 1)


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


def _category(classical: str, quantum: str) -> str:
    if classical in ("broken", "weak"):
        return "acute"
    return "none" if quantum == "safe" else "quantum"      # unknown counts as threatened


def _priority(category: str, urgent: bool) -> int:
    if category == "acute":
        return 0
    if category == "quantum":
        return 1 if urgent else 2
    return 3


def _mosca(role: str, x: int, y: int, horizon: dict, certs=(), only_certs=False) -> dict:
    """Mosca's rule for one algorithm at one source, with the year at which it tips.

    Urgency 4 = too late in every scenario, 3 = too late at the planning horizon (or no more
    than two years of slack), 2 = up to five years of slack, 1 = more."""
    year, secret = horizon["year"], role == "confidentiality"
    plan = horizon["plan" if secret else "sig"]
    late = max(plan, horizon["late" if secret else "plan"])
    x = x if secret else 0
    tipping = year + x + y
    urgent = tipping > plan
    slack = plan - tipping
    urgency = 4 if tipping > late else 3 if slack <= 2 else 2 if slack <= 5 else 1

    if secret:
        text = (f"The data stays secret for {x} years and migration takes {y}, which reaches "
                f"{tipping}. A quantum computer is assumed by {plan}. ")
        if urgent:
            text += ("Traffic recorded today could be decrypted later, so migrate now. "
                     + (f"That holds even if it only arrives in {late}." if urgency == 4 else
                        f"This changes only if it arrives in {tipping} or later."))
        else:
            text += f"There is time: it becomes urgent if one arrives before {tipping}."
    else:
        text = (f"{'Signatures' if role == 'signature' else 'Checksums'} cannot be forged "
                f"retroactively, so only the {y} years of migration count, which reach {tipping}. "
                f"A quantum computer is assumed by {plan} here, the early estimate. "
                + ("That is too late, so migrate now." if urgent else
                   f"Plan the migration: it becomes urgent if one arrives before {tipping}."))

    outlive = [c for c in certs if c["year"] >= plan]
    if role == "signature" and certs:
        last = max(certs, key=lambda c: c["year"])
        if outlive:
            urgency = max(urgency, 3)
            text += (f" The certificate {last['name']} stays valid until {last['until']}, past "
                     f"that date: replace it, it will not expire in time.")
        else:
            text += f" The certificates found expire by {last['until']}"
            if only_certs and not urgent:
                urgency = min(urgency, 2)
                text += ", so switching at a renewal is enough."
            else:
                text += "."
    return {"urgent": urgent, "urgency": urgency, "tippingYear": tipping, "text": text,
            "dueYear": plan - x, "outlivesCrqc": bool(outlive)}


def _deadline(due: int | None, until: int | None, year: int, y: int) -> dict:
    """When the migration must be finished and started: the earlier of Mosca's date (Z − X)
    and the last year the policy recommends the mechanism. A date in the past is now."""
    dates = [d for d in (due, until) if d is not None]
    if not dates:
        return {"deadlineYear": None, "startByYear": None, "deadlineBasis": "",
                "overdue": False, "policyUntil": None}
    first = min(dates)
    return {"deadlineYear": max(first, year), "startByYear": max(first - y, year),
            "deadlineBasis": "mosca" if first == due else "policy",
            "overdue": first < year, "policyUntil": until}


def _summary(a: dict, category: str) -> str:
    if a["nonSecurity"]:
        return ("Only used where the code declares it as not security relevant "
                "(usedforsecurity=False), no action needed.")
    if category == "acute":
        base = ("Broken with today's computers, replace immediately."
                if a["classical"] == "broken"
                else "Weak with today's computers and should be replaced.")
        return base + (f" Weaknesses: {', '.join(a['cwes'])} (see linked CWE)." if a["cwes"] else "")
    if category == "quantum":
        if a["quantum"] == "unsafe":
            return "Secure today, but a future quantum computer (Shor's algorithm) can break it."
        return "Quantum resistance unknown, treated as at risk as a precaution."
    return "Quantum-safe and secure today, no action needed."


def _library_summary(lib: dict) -> str:
    n = len(lib["cves"])
    text = (f"{n} open CVE{'s' if n > 1 else ''}, worst severity {lib['severity']}. "
            f"Update the library; the algorithms it provides are rated separately.")
    if not lib["confirmed"]:
        text += (" The installed version is not pinned, so check first whether yours is "
                 "affected.")
    return text


def _certificates(cbom: dict) -> dict:
    """(algorithm bom-ref, source) -> the certificates whose public key uses it."""
    out: dict[tuple, list] = {}
    for c in inventory.certificates(cbom):
        until = c["notValidAfter"][:10]
        if not until[:4].isdigit() or c["expired"]:
            continue
        for source in c["sources"] or [""]:
            out.setdefault((c["subjectPublicKeyRef"], source), []).append(
                {"name": c["name"], "until": until, "year": int(until[:4]),
                 "occurrences": c["occurrences"]})
    return out


def analyze(cbom: dict, config) -> dict:
    year = date.today().year
    z = int(config.risk.get("crqcYear", 2035))
    z_sig = int(config.risk.get("crqcYearSignatures", 2030))
    z_late = max(z, int(config.risk.get("crqcYearLate", 2040)))
    horizon = {"year": year, "plan": z, "sig": z_sig, "late": z_late}

    assets: dict[str, dict] = {}
    matrix: dict[str, list] = {"acute": [], "quantum": []}     # (component × asset) risk objects

    def asset(label: str, kind: str = "source") -> dict:
        if label not in assets:
            cfg_a = config.asset(label)
            assets[label] = {"asset": label, "kind": kind,
                             "shelfLifeYears": config.shelf_life(label),
                             "migrationYears": config.migration_years(label),
                             "criticality": cfg_a.get("criticality", "unknown"),
                             # QER governance fields (Zelenovic quantum exposure register):
                             "owner": cfg_a.get("owner", ""),            # asset owner (RACI)
                             "riskOwner": cfg_a.get("riskOwner", ""),    # accountable for the risk decision
                             "dataClassification": cfg_a.get("dataClassification", ""),
                             "acute": 0, "quantum": 0, "none": 0, "urgent": False, "verdicts": [],
                             "deadlineYear": None}
        return assets[label]

    def record(label: str, component: str, category: str, urgency: int, served: set,
               urgent: bool = False, deadline: int | None = None, **extra) -> None:
        """Book one risk object: count it at its asset and place it in the matrix."""
        st = asset(label)
        st[category] += 1
        st["urgent"] = st["urgent"] or urgent
        st["verdicts"].append(f"{component} [{category}{' · urgent' if urgent else ''}]")
        if deadline is not None:
            st["deadlineYear"] = min(st["deadlineYear"] or deadline, deadline)
        if category == "none":
            return
        level, state = _impact(config, label, served)
        cat, rank = _risk_category(urgency, level)
        treat = config.treatment(label, component)
        matrix[category].append({
            "component": component, "asset": label, "urgency": urgency,
            "impactLevel": level, "impactState": state, "category": cat, "categoryRank": rank,
            "allowedTreatments": _allowed_treatments(level),
            "treatment": treat.get("option", ""), "treatmentNote": treat.get("note", ""),
            # decision defaults to the asset's risk owner (RACI), unless overridden
            "decidedBy": treat.get("decidedBy") or config.asset(label).get("riskOwner", ""),
            "exposure": "network" if st["kind"] in _EXPOSED_KINDS else "code", **extra})

    for s in inventory.sources(cbom):
        asset(s["label"], s["kind"])

    items = []
    progress = {"open": 0, "mitigated": 0, "conflicts": 0}
    certs = _certificates(cbom)
    for a in inventory.crypto_assets(cbom):
        category = "none" if a["nonSecurity"] else _category(a["classical"], a["quantum"])
        overlay = config.component(a["canonical"])
        status = overlay.get("migrationStatus", "not-started")
        extra = {"migrationStatus": status,
                 "vendorDependency": bool(overlay.get("vendorDependency", False))}
        mitigated = category == "quantum" and status in _MITIGATED
        conflict = category == "quantum" and status == "pqc-only"
        if category == "quantum":
            progress["mitigated" if mitigated else "open"] += 1
            progress["conflicts"] += conflict
        until = policy_until(config.policy, a) if category == "quantum" else None

        worst: dict = {}                       # the most pressing verdict over all sources
        dates: dict = _deadline(year if category == "acute" else None, None, year, 0)
        exposed = a["sink"]
        for label in a["sources"] or [""]:
            role = a["roles"].get(label, a["role"])
            urgency, urgent, due = _acute_urgency(a["classical"]), False, dates
            if category == "quantum":
                found = certs.get((a["ref"], label), [])
                in_certs = {o for c in found for o in c["occurrences"]}
                here = {o for o in a["occurrences"]
                        if not label or o.startswith(f"{label}::")}
                y = config.migration_years(label)
                m = _mosca(role, config.shelf_life(label), y, horizon, found,
                           bool(here) and here <= in_certs)
                due = _deadline(m["dueYear"], until, year, y)
                if mitigated:
                    m.update(urgent=False, urgency=1,
                             text=f"Marked as {status}: {_MITIGATED[status]}.")
                    due = _deadline(None, None, year, y)
                elif conflict:
                    m["text"] = ("Marked as pqc-only, but the scan still finds it. Either the "
                                 "migration is incomplete or the status is wrong. " + m["text"])
                urgency, urgent = m["urgency"], m["urgent"]
                if not worst or (m["urgency"], m["tippingYear"]) > (worst["urgency"],
                                                                   worst["tippingYear"]):
                    worst = m
                if dates["deadlineYear"] is None or (
                        due["deadlineYear"] is not None
                        and due["startByYear"] < dates["startByYear"]):
                    dates = due
            if label:
                record(label, a["canonical"], category, urgency,
                       _objectives_for(a["primitive"], role), urgent, due["deadlineYear"],
                       role=role, primitive=a["primitive"], quantum=a["quantum"],
                       classical=a["classical"], **extra)
                exposed = exposed or assets[label]["kind"] in _EXPOSED_KINDS
        urgent = bool(worst.get("urgent"))
        items.append({
            "component": a["canonical"], "name": a["name"], "kind": a["assetType"],
            "primitive": a["primitive"], "category": category, "role": a["role"],
            "quantum": a["quantum"], "classical": a["classical"], "sources": a["sources"],
            "cves": [], "cwes": a["cwes"], "exposure": "network" if exposed else "code",
            "urgent": urgent, "priority": _priority(category, urgent),
            "summary": _summary(a, category), "mosca": worst.get("text", ""),
            "tippingYear": None if mitigated else worst.get("tippingYear"),
            "outlivesCrqc": worst.get("outlivesCrqc", False),
            "mitigated": mitigated, "statusConflict": conflict, **dates, **extra})

    # a library with an open CVE is a risk object of its own
    for lib in inventory.vulnerable_libraries(cbom):
        component = f"{lib['name']} {lib['version']}".strip()
        extra = {"migrationStatus": "not-applicable", "vendorDependency": False,
                 "role": "library", "primitive": "library", "quantum": "", "classical": ""}
        now = _deadline(year, None, year, 0)
        for label in lib["sources"]:
            record(label, component, "acute", _acute_urgency("", lib["severity"]),
                   set(SECURITY_OBJECTIVES), deadline=year, **extra)
        items.append({
            "component": component, "name": lib["name"], "kind": "library", "category": "acute",
            "sources": lib["sources"], "cves": lib["cves"], "cwes": [], "exposure": "code",
            "urgent": False, "priority": 0, "summary": _library_summary(lib), "mosca": "",
            "tippingYear": None, "outlivesCrqc": False, "mitigated": False,
            "statusConflict": False, "algorithms": lib["algorithms"], **now, **extra})

    unknowns = []
    for u in config.unknowns:
        label = u.get("asset") or "unknown"
        asset(label, "unknown")
        y = config.migration_years(label)
        m = _mosca("confidentiality", config.shelf_life(label), y, horizon)
        due = _deadline(m["dueYear"], None, year, y)
        record(label, u.get("label", "") or label, "quantum", m["urgency"],
               set(SECURITY_OBJECTIVES), m["urgent"], due["deadlineYear"],
               role="confidentiality", primitive="unknown", quantum="unknown",
               classical="unknown", migrationStatus="not-started", vendorDependency=False)
        progress["open"] += 1
        unknowns.append({
            "label": u.get("label", ""), "info": u.get("info", ""), "asset": label,
            "category": "quantum", "urgent": m["urgent"], "mosca": m["text"],
            "summary": "Manually declared unknown (e.g. OT/IoT), placed in quantum risk as a precaution."})

    # finalize the per-asset human-in-the-loop impact state
    for label, st in assets.items():
        st["securityObjectives"] = config.security_objectives(label)
        st["economicDamage"] = config.economic_damage(label)
        st["impactState"] = _impact(config, label, set(SECURITY_OBJECTIVES))[1]

    counts = {c: sum(i["category"] == c for i in items) for c in ("acute", "quantum", "none")}
    counts["quantum"] += len(unknowns)
    return {
        "params": {"crqcYear": z, "crqcYearSignatures": z_sig, "crqcYearLate": z_late,
                   "migrationYears": int(config.risk.get("migrationYears", 3)),
                   "yearsUntilCrqc": max(0, z - year),
                   "yearsUntilCrqcSignatures": max(0, z_sig - year),
                   "defaultShelfLifeYears": int(config.risk["defaultShelfLifeYears"])},
        "buckets": counts,
        "progress": progress,
        # what can be recorded on the wire today comes before what is only in code
        "items": sorted(items, key=lambda i: (i["priority"], i["exposure"] != "network",
                                              i["component"])),
        # order: urgent first, then by business criticality, then acute count
        "assets": sorted(assets.values(),
                         key=lambda s: (0 if s["urgent"] else 1,
                                        -_CRIT_RANK.get(s["criticality"], 0),
                                        -s["acute"], s["asset"])),
        "unknowns": unknowns,
        # one BSI 200-3 risk matrix (impact × urgency) per threat regime
        "riskMatrix": {
            "axes": {
                "impact": ["negligible", "limited", "substantial", "existential"],
                "urgencyAcute": ["low", "medium", "high", "critical"],
                "urgencyQuantum": ["watch", "mid-term", "urgent", "overdue"],
                "category": ["low", "medium", "high", "very high"],
            },
            "acute": {"cells": _matrix_cells(matrix["acute"])},
            "quantum": {"cells": _matrix_cells(matrix["quantum"])},
        },
    }
