"""Check a CBOM against a governance policy (BSI TR-02102 template or custom)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date

from . import inventory

_SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "none": 1, "unknown": 0}


@dataclass
class Violation:
    component: str          # canonical, e.g. "RSA-2048"
    name: str               # algorithm name, e.g. "RSA"
    kind: str               # DISALLOWED | KEY_SIZE | MODE | PARAM_SET | DEPRECATED | NOT_ALLOWED | QUANTUM_NOT_ALLOWED
    severity: str           # high | medium | low
    detail: str
    reference: str = ""     # the cited policy clause (e.g. TR-02102 recommendation)
    sources: list = field(default_factory=list)


@dataclass
class TimelineEntry:
    """A dated transition: when a still-compliant mechanism stops being recommended."""
    component: str
    name: str
    year: int
    kind: str               # classical-sunset | quantum-mandate
    detail: str
    sources: list = field(default_factory=list)


@dataclass
class Recommendation:
    """Advisory only — a known CVE in a library that provides an algorithm.

    Deliberately NOT a policy violation: TR-02102/policy compliance is about
    *allowed* algorithms and key sizes, which is distinct from whether a specific
    library version is *actually* vulnerable. Recommendations never make a CBOM
    non-compliant; they point you at the CVE/CWE so you can verify it yourself.
    """
    id: str                 # CVE-… or GHSA-…
    severity: str           # critical | high | medium | low | unknown
    libraries: list = field(default_factory=list)   # libraries the CVE affects
    components: list = field(default_factory=list)   # algorithms provided by those libraries
    cwes: list = field(default_factory=list)         # related weakness ids on those algorithms
    sources: list = field(default_factory=list)


@dataclass
class Advisory:
    """A policy note that does not make the inventory non-compliant (e.g. a hybrid whose
    classical part the issuer does not list, or a scheme whose standard is still pending)."""
    component: str
    detail: str
    reference: str = ""
    sources: list = field(default_factory=list)


@dataclass
class Waived:
    """A violation suppressed by an active, justified waiver (accepted risk)."""
    component: str
    kind: str
    detail: str
    reason: str
    expires: int
    expiring_soon: bool
    approved_by: str = ""


@dataclass
class ComplianceResult:
    violations: list
    checked: int
    policy_name: str
    recommendations: list = field(default_factory=list)
    timeline: list = field(default_factory=list)    # dated transitions (still-compliant sunsets)
    waived: list = field(default_factory=list)       # violations accepted via active waivers
    advisories: list = field(default_factory=list)   # non-blocking policy notes

    @property
    def compliant(self) -> bool:
        # only un-waived policy violations decide compliance — CVE recommendations are advisory
        return not self.violations


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def _param_number(asset: dict) -> int | None:
    """The asset's parameter set as a number. ``parameterSetIdentifier`` is not always
    numeric (``SHA2-128s``, ``640-AES``, ``460896f``); its largest number is the size the
    issuers' tables use (SLH-DSA-…-128s -> 128, FrodoKEM-640-AES -> 640)."""
    if asset.get("parameterSet") is not None:
        return asset["parameterSet"]
    nums = [int(n) for n in re.findall(r"\d+", asset.get("parameterSetRaw") or "")]
    return max(nums) if nums else None


def _sunset(entry: dict, asset: dict) -> int | None:
    """The applicable end year: signature-only use may run longer (RSA, EC curves)."""
    later = entry.get("untilSignatureOnly")
    return later if later and asset.get("role") == "signature" else entry.get("until")


def policy_until(policy: dict, asset: dict) -> int | None:
    """The last year `policy` recommends this asset, or None if it names no end.

    Shared with the risk analysis, so both give the same date for the same mechanism."""
    keys = {_norm(asset["name"]), _norm(asset["canonical"])}
    if asset["assetType"] == "protocol":
        entries = [v for k, v in (policy.get("protocols") or {}).items() if _norm(k) in keys]
    else:
        entries = [e for e in policy.get("allowed") or [] if _norm(e["name"]) in keys]
    years = [y for y in (_sunset(e, asset) for e in entries) if y]
    years += [int(y) for k, y in (policy.get("deprecations") or {}).items() if _norm(k) in keys]
    return min(years) if years else None


def _waiver_year(expires) -> int:
    try:
        return int(str(expires)[:4])
    except (ValueError, TypeError):
        return 0


def _apply_waivers(viols: list, waivers: list, today_year: int):
    """Partition violations into (still-active, waived). A waiver matches a violation by
    component or algorithm name (and optional kind) and suppresses it while not expired."""
    norm_waivers = []
    for w in waivers or []:
        if not isinstance(w, dict):
            continue
        target = _norm(w.get("component") or w.get("name") or "")
        if not target:
            continue
        norm_waivers.append((target, _norm(w.get("kind") or ""), w))
    remaining, waived = [], []
    for v in viols:
        keys = {_norm(v.component), _norm(v.name)}
        hit = next((w for (t, k, w) in norm_waivers
                    if t in keys and (not k or k == _norm(v.kind))), None)
        if hit is None:
            remaining.append(v)
            continue
        year = _waiver_year(hit.get("expires"))
        if year and year < today_year:                 # expired -> the violation stands
            remaining.append(v)
            continue
        waived.append(Waived(v.component, v.kind, v.detail,
                             hit.get("reason") or hit.get("justification") or "",
                             year, bool(year and year - today_year <= 1),
                             hit.get("approvedBy") or hit.get("approved_by") or ""))
    return remaining, waived


def check(cbom: dict, policy: dict, today_year: int | None = None,
          waivers: list | None = None) -> ComplianceResult:
    today_year = today_year or date.today().year
    allow_index = {_norm(e["name"]): e for e in (policy.get("allowed") or [])}
    disallowed = {_norm(x) for x in (policy.get("disallowed") or [])}
    min_sizes = {_norm(k): v for k, v in (policy.get("minKeySizes") or {}).items()}
    deprec = {_norm(k): int(v) for k, v in (policy.get("deprecations") or {}).items()}
    require_qs = bool(policy.get("requireQuantumSafe"))

    transitions = policy.get("transitions") or {}
    protocols = {_norm(k): v for k, v in (policy.get("protocols") or {}).items()}
    advisories: list = []
    assets = inventory.crypto_assets(cbom)
    present = {_norm(x["canonical"]) for x in assets}
    viols, checked, timeline = [], 0, []
    for a in assets:
        if a["assetType"] == "protocol":       # TLS/SSH versions, cleartext
            if a["classical"] == "broken":
                viols.append(Violation(a["canonical"], a["name"], "DISALLOWED", "high",
                    f"{a['canonical']} is a broken/forbidden protocol", sources=a["sources"]))
            elif a["classical"] == "weak":
                viols.append(Violation(a["canonical"], a["name"], "WEAK_PROTOCOL", "medium",
                    f"{a['canonical']} is a weak/deprecated protocol version", sources=a["sources"]))
            else:
                pentry = protocols.get(_norm(a["canonical"]))
                puntil = (pentry or {}).get("until")
                if puntil and today_year > puntil:
                    viols.append(Violation(a["canonical"], a["name"], "DEPRECATED", "medium",
                        f"{a['canonical']} recommended only until {puntil} (now {today_year})",
                        pentry.get("reference", ""), a["sources"]))
                elif puntil:
                    timeline.append(TimelineEntry(a["canonical"], a["name"], puntil,
                        "classical-sunset",
                        f"{a['canonical']} recommended until {puntil}; move to TLS 1.3 with a "
                        f"hybrid post-quantum key exchange", a["sources"]))
            continue
        if a["assetType"] != "algorithm":
            continue
        checked += 1
        keys = {_norm(a["name"]), _norm(a["canonical"])}
        if a["nonSecurity"]:
            advisories.append(Advisory(a["canonical"],
                f"{a['canonical']} is only used where the code declares it as not security "
                f"relevant (usedforsecurity=False), so the policy does not apply", "", a["sources"]))
            continue

        if keys & disallowed or a["classical"] == "broken":
            viols.append(Violation(a["canonical"], a["name"], "DISALLOWED", "high",
                f"{a['canonical']} is forbidden by policy / classically broken", sources=a["sources"]))
            continue

        for k in keys:
            if k in deprec and today_year > deprec[k]:
                viols.append(Violation(a["canonical"], a["name"], "DEPRECATED", "medium",
                    f"{a['canonical']} only allowed until {deprec[k]} (now {today_year})", sources=a["sources"]))
                break

        if allow_index:                          # allow-list mode
            entry = next((allow_index[k] for k in keys if k in allow_index), None)
            if entry is None:
                viols.append(Violation(a["canonical"], a["name"], "NOT_ALLOWED", "medium",
                    f"{a['canonical']} is not on the recommended list", sources=a["sources"]))
            else:
                ref = entry.get("reference", "")
                pnum = _param_number(a)
                mn = entry.get("minParameterSet")
                if mn and pnum is not None and pnum < mn:
                    viols.append(Violation(a["canonical"], a["name"], "KEY_SIZE", "high",
                        f"{a['canonical']} key size {pnum} < required {mn}", ref, a["sources"]))
                psets = entry.get("parameterSets")
                if psets and pnum is not None and pnum not in psets:
                    viols.append(Violation(a["canonical"], a["name"], "PARAM_SET", "medium",
                        f"{a['canonical']} parameter set {pnum} not in recommended "
                        f"{psets}", ref, a["sources"]))
                # a note can be moot: "offer the BSI variant as well" when it is offered already
                moot = {_norm(x) for x in entry.get("advisoryUnlessPresent") or []} & present
                if entry.get("advisory") and not moot:
                    advisories.append(Advisory(a["canonical"], entry["advisory"], ref, a["sources"]))
                modes = entry.get("modes")
                if modes and a["mode"] and a["mode"].lower() not in [m.lower() for m in modes]:
                    viols.append(Violation(a["canonical"], a["name"], "MODE", "medium",
                        f"mode '{a['mode']}' not permitted for {a['name']} (allowed: {', '.join(modes)})",
                        ref, a["sources"]))
                # still listed, but the issuer advises against it for new systems (e.g. BSI on
                # Classic McEliece, published 2026-10-01): existing (hybrid) use may be waived, new use not
                since = entry.get("notForNewSystemsSince")
                if since:
                    viols.append(Violation(a["canonical"], a["name"], "DEPRECATED", "medium",
                        f"{a['canonical']} should no longer be used in new systems (since {since})"
                        + ("; existing use only in hybrid mode" if entry.get("hybridOnly") else ""),
                        ref, a["sources"]))
                # dated transition: a still-recommended classical mechanism with a sunset
                until = _sunset(entry, a)
                too_small = bool(mn and pnum is not None and pnum < mn)
                if until and not too_small:      # an undersized key has no sunset to plan for
                    if today_year > until:
                        viols.append(Violation(a["canonical"], a["name"], "DEPRECATED", "medium",
                            f"{a['canonical']} recommended only until {until} (now {today_year})",
                            ref, a["sources"]))
                    else:
                        timeline.append(TimelineEntry(a["canonical"], a["name"], until,
                            "classical-sunset",
                            f"{a['canonical']} recommended until {until}; plan migration to a "
                            f"quantum-safe (hybrid) scheme", a["sources"]))
        else:                                    # deny-list mode
            for k in keys:
                if k in min_sizes and a["parameterSet"] is not None and a["parameterSet"] < min_sizes[k]:
                    viols.append(Violation(a["canonical"], a["name"], "KEY_SIZE", "high",
                        f"{a['canonical']} key size {a['parameterSet']} < required {min_sizes[k]}",
                        sources=a["sources"]))
                    break

        if require_qs and a["quantum"] == "unsafe":
            viols.append(Violation(a["canonical"], a["name"], "QUANTUM_NOT_ALLOWED", "medium",
                f"{a['canonical']} is not quantum-safe (policy requires PQC)", sources=a["sources"]))

    # policy-level quantum-migration milestone (applies once if any classical asset present)
    qsr = transitions.get("quantumSafeRequiredBy")
    if qsr and any(x["assetType"] == "algorithm" and x["quantum"] == "unsafe" for x in assets):
        timeline.append(TimelineEntry("(policy)", "Quantum-safe migration", int(qsr),
            "quantum-mandate",
            f"{transitions.get('quantumSafeScope', 'high-assurance use')}: migrate to quantum-safe "
            f"schemes by {qsr}. The BSI recommends classical signatures until "
            f"{transitions.get('classicalSignatureUntil', qsr)}, but long-lived signing keys deserve "
            f"priority: Google moved its post-quantum migration target to 2029 and puts "
            f"authentication first, which Cloudflare reads as concern about Q-Day as soon as 2030 "
            f"(Cloudflare, 2026-04-07: https://blog.cloudflare.com/post-quantum-roadmap/).", []))
    timeline.sort(key=lambda t: t.year)

    # advisory CVE recommendations (not violations), aggregated per CVE id
    recs: dict[str, Recommendation] = {}
    for a in assets:
        for c in a.get("cves", []):
            if not c["id"]:
                continue
            r = recs.get(c["id"]) or recs.setdefault(
                c["id"], Recommendation(id=c["id"], severity=c["severity"]))
            r.severity = c["severity"] if _SEVERITY_RANK.get(
                c["severity"], 0) > _SEVERITY_RANK.get(r.severity, 0) else r.severity
            for value, bucket in ((c["library"], r.libraries), (a["canonical"], r.components)):
                if value and value not in bucket:
                    bucket.append(value)
            for w in a["cwes"]:
                if w not in r.cwes:
                    r.cwes.append(w)
            for s in a["sources"]:
                if s not in r.sources:
                    r.sources.append(s)
    recommendations = sorted(recs.values(),
                             key=lambda r: (-_SEVERITY_RANK.get(r.severity, 0), r.id))

    viols, waived = _apply_waivers(viols, waivers, today_year)
    return ComplianceResult(viols, checked, policy.get("name", "policy"),
                            recommendations, timeline, waived, advisories)
