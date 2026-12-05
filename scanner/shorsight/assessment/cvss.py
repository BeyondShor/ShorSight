"""Compute a CVSS v3.x base score from its vector string.

OSV records carry the CVSS *vector* (e.g. ``CVSS:3.1/AV:N/AC:L/...``) but often
no numeric base score. The base-score formula is fully specified by FIRST, so we
derive the number deterministically and offline. Implements the CVSS 3.1 spec
(also used for 3.0 vectors; the only practical difference is the round-up rule).
"""
from __future__ import annotations

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}


def _roundup(value: float) -> float:
    """CVSS 3.1 round-up: smallest one-decimal number >= value."""
    scaled = round(value * 100000)
    if scaled % 10000 == 0:
        return scaled / 100000
    return (math.floor(scaled / 10000) + 1) / 10.0


def base_score(vector: str) -> float | None:
    """Return the CVSS base score for a 3.0/3.1 vector, or None if unparseable."""
    if not vector or "CVSS:3" not in vector:
        return None
    metrics: dict[str, str] = {}
    for part in vector.split("/"):
        if ":" in part and not part.startswith("CVSS"):
            k, v = part.split(":", 1)
            metrics[k] = v
    try:
        scope_changed = metrics["S"] == "C"
        pr_table = _PR_CHANGED if scope_changed else _PR_UNCHANGED
        exploitability = (8.22 * _AV[metrics["AV"]] * _AC[metrics["AC"]]
                          * pr_table[metrics["PR"]] * _UI[metrics["UI"]])
        isc_base = 1 - ((1 - _CIA[metrics["C"]]) * (1 - _CIA[metrics["I"]])
                        * (1 - _CIA[metrics["A"]]))
        if scope_changed:
            impact = 7.52 * (isc_base - 0.029) - 3.25 * (isc_base - 0.02) ** 15
        else:
            impact = 6.42 * isc_base
    except KeyError:
        return None

    if impact <= 0:
        return 0.0
    raw = (impact + exploitability) * (1.08 if scope_changed else 1.0)
    return _roundup(min(raw, 10.0))


def severity_for(score: float | None) -> str:
    """Qualitative severity rating for a base score (CVSS 3.1 bands)."""
    if score is None:
        return "unknown"
    if score == 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"
