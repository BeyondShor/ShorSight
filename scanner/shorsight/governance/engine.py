"""Orchestrate the governance analyses into one result (compliance/risk/camm/migration)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

from . import camm, compliance, risk
from .absorb import absorb


@dataclass
class GovernanceResult:
    compliance: dict = field(default_factory=dict)
    risk: dict = field(default_factory=dict)
    camm: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"compliance": self.compliance, "risk": self.risk, "camm": self.camm}


def run(cbom: dict, config) -> GovernanceResult:
    """Evaluate `cbom` against `config`.

    A CBOM that was enriched carries the manual record itself, so it is folded in first —
    filling only what `config` does not already state. That is what lets an exported
    document be re-evaluated on its own, without the governance.json beside it."""
    config = absorb(cbom, config)
    res = GovernanceResult()

    cr = compliance.check(cbom, config.policy, waivers=getattr(config, "waivers", []))
    res.compliance = {
        "policy": cr.policy_name,
        "checked": cr.checked,
        "compliant": cr.compliant,
        "violations": [asdict(v) for v in cr.violations],
        "recommendations": [asdict(r) for r in cr.recommendations],
        "timeline": [asdict(t) for t in cr.timeline],
        "waived": [asdict(w) for w in cr.waived],
        "advisories": [asdict(a) for a in cr.advisories],
    }

    res.risk = risk.analyze(cbom, config)
    res.camm = camm.evaluate(cbom, config)
    return res
