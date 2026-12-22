"""Load / save / default the editable `governance.json` configuration."""
from __future__ import annotations

import json
from dataclasses import dataclass
from importlib import resources

# CRQC = cryptographically relevant quantum computer. Two horizons, because the
# urgency of the two crypto roles differs:
#   * crqcYear (2035) — the horizon of BSI TR-02102 (classical signatures until 2035); used for confidentiality /
#     key agreement, where "harvest-now-decrypt-later" already forces early migration.
#   * crqcYearSignatures (2030) — Cloudflare's reading of Google's 2029 migration target (Q-Day
#     "as soon as 2030", 2026-04-07); used
#     for signatures, whose forgery window opens exactly at CRQC arrival (no harvest-now
#     grace), so the earliest credible date is the prudent planning horizon.
# Source for the 2030 estimate: https://blog.cloudflare.com/post-quantum-roadmap/
#   * crqcYearLate (2040) — the late end of the range: the BSI considers a CRQC likely within
#     15 years of 2025. An asset that fails even this date is overdue in every scenario.
_DEFAULT_RISK = {"crqcYear": 2035, "crqcYearSignatures": 2030, "crqcYearLate": 2040,
                 "migrationYears": 3, "defaultShelfLifeYears": 10}

# The four security objectives a human rates per asset on a 1–4 scale.
# Availability is intentionally excluded — cryptography does not protect it.
SECURITY_OBJECTIVES = ("confidentiality", "integrity", "authenticity", "nonRepudiation")


def treatment_key(asset: str, component: str) -> str:
    """Stable key for a per-tuple (asset × component) risk-treatment decision."""
    return f"{asset} :: {component}"


def _policy_template(name: str) -> dict:
    if name == "blank":
        return {"name": "Custom policy", "allowed": [], "disallowed": [],
                "minKeySizes": {}, "deprecations": {}, "requireQuantumSafe": False}
    return json.loads(resources.files("shorsight.knowledge.data")
                      .joinpath("policy_tr02102.json").read_text("utf-8"))


@dataclass
class GovernanceConfig:
    """Thin, tolerant wrapper over the governance.json dict (round-trips cleanly)."""

    data: dict
    # Which risk keys the caller actually stated. Every key ends up set (the defaults fill
    # the rest), so this is the only way to tell a chosen 2035 from an assumed one — which
    # decides whether a value carried by an enriched CBOM may fill it in (see `absorb`).
    explicit_risk: frozenset = frozenset()

    @classmethod
    def from_dict(cls, d: dict | None) -> GovernanceConfig:
        d = dict(d or {})
        stated = frozenset(d.get("risk") or {})
        d.setdefault("schemaVersion", 1)
        d.setdefault("policy", _policy_template("blank"))
        d["risk"] = {**_DEFAULT_RISK, **(d.get("risk") or {})}
        d.setdefault("assets", {})
        d.setdefault("components", {})
        d.setdefault("treatments", {})
        d.setdefault("unknowns", [])
        d.setdefault("camm", {})
        d.setdefault("waivers", [])
        return cls(d, stated)

    def to_dict(self) -> dict:
        return self.data

    # section accessors
    @property
    def policy(self) -> dict: return self.data["policy"]
    @property
    def risk(self) -> dict: return self.data["risk"]
    @property
    def assets(self) -> dict: return self.data["assets"]
    @property
    def components(self) -> dict: return self.data.get("components", {})
    @property
    def treatments(self) -> dict: return self.data.get("treatments", {})
    @property
    def unknowns(self) -> list: return self.data["unknowns"]
    @property
    def camm(self) -> dict: return self.data["camm"]
    @property
    def waivers(self) -> list: return self.data.get("waivers", [])

    def asset(self, label: str) -> dict:
        return self.assets.get(label, {})

    def component(self, canonical: str) -> dict:
        """Per-crypto-asset manual overlay (migrationStatus, vendorDependency)."""
        return self.components.get(canonical, {})

    def shelf_life(self, label: str) -> int:
        return int(self.asset(label).get("shelfLifeYears", self.risk["defaultShelfLifeYears"]))

    def migration_years(self, label: str) -> int:
        """Mosca's Y for an asset — a per-asset override, else the global default."""
        v = self.asset(label).get("migrationYears")
        return int(v) if v is not None else int(self.risk["migrationYears"])

    def security_objectives(self, label: str) -> dict:
        """Human-set security objectives (1–4) for an asset; empty dict if not yet assessed."""
        so = self.asset(label).get("securityObjectives") or {}
        out = {}
        for k in SECURITY_OBJECTIVES:
            try:
                out[k] = int(so[k])
            except (KeyError, TypeError, ValueError):
                pass
        return out

    def economic_damage(self, label: str):
        """Human-set business damage on asset failure (1–4), or None if not assessed."""
        try:
            return int(self.asset(label)["economicDamage"])
        except (KeyError, TypeError, ValueError):
            return None

    def treatment(self, asset: str, component: str) -> dict:
        """Per-tuple risk-treatment decision (option / note / decidedBy)."""
        return self.treatments.get(treatment_key(asset, component), {})


def stale_policy(cfg: GovernanceConfig):
    """``(embedded_revision, bundled_revision)`` when `cfg` carries an older copy of the
    bundled TR-02102 template, else None.

    A governance.json embeds its policy, so a template update (e.g. the BSI's note on
    Classic McEliece, published 2026-10-01) never reaches an existing file on its own. Only a policy that
    still names the template's standard is compared — a custom policy is the user's own."""
    bundled = _policy_template("tr-02102")
    pol = cfg.policy or {}
    if pol.get("standard") != bundled.get("standard"):
        return None
    have, want = str(pol.get("revision") or ""), str(bundled.get("revision") or "")
    return (have or "(none)", want) if want and have < want else None


def refresh_policy(cfg: GovernanceConfig) -> GovernanceConfig:
    """Replace the embedded policy with the bundled TR-02102 template; everything else
    (assets, components, treatments, waivers, risk, CAMM) is kept as it is."""
    cfg.data["policy"] = _policy_template("tr-02102")
    return cfg


def default_config(template: str = "tr-02102") -> GovernanceConfig:
    return GovernanceConfig.from_dict(
        {"policy": _policy_template("blank" if template == "blank" else "tr-02102"),
         "risk": dict(_DEFAULT_RISK)})


def starter_config(template: str = "tr-02102") -> GovernanceConfig:
    """Like default_config but with documented example `assets`/`components` entries, so a
    hand-edited governance.json shows exactly which manual MV-CBOM fields can be filled in.

    Only used for `policy init` (the written template) — NOT the runtime default, whose
    example keys would otherwise attach to real scanned sources/algorithms.
    """
    cfg = default_config(template)
    cfg.data["assets"] = {
        "example-source-label (a scanned repo / dir / pcap — match crypto:source)": {
            "owner": "", "riskOwner": "", "dataClassification": "",
            "criticality": "medium", "shelfLifeYears": 10,
            # optional per-asset Mosca migration time (Y); falls back to risk.migrationYears
            "migrationYears": 3,
            # security objectives (1–4) — human-set impact drivers per asset (BSI-200-3 inspired)
            "securityObjectives": {"confidentiality": 2, "integrity": 2,
                                   "authenticity": 2, "nonRepudiation": 1},
            # economic damage on asset failure (1–4) — BIA/SBF complement
            "economicDamage": 2,
        }
    }
    cfg.data["components"] = {
        "RSA-2048 (a crypto asset canonical name)": {
            "migrationStatus": "not-started", "vendorDependency": False,
        }
    }
    cfg.data["treatments"] = {
        "example-source-label :: RSA-2048": {
            "option": "reduce",         # avoid | reduce | transfer | accept
            "note": "", "decidedBy": "",
        }
    }
    return cfg


def load_config(path: str) -> GovernanceConfig:
    with open(path, encoding="utf-8") as fh:
        return GovernanceConfig.from_dict(json.load(fh))


def save_config(path: str, cfg: GovernanceConfig) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(cfg.to_dict(), fh, indent=2, ensure_ascii=False)
