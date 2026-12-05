"""Emit compliance violations as SARIF 2.1.0 (for CI code-scanning / annotations).

SARIF lets the policy verdict show up inline in a pull request (GitHub/GitLab code
scanning) next to the offending file:line, alongside the human report and the JSON
governance result.
"""
from __future__ import annotations

_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
_LEVEL = {"high": "error", "medium": "warning", "low": "note"}
_RULE_HELP = {
    "DISALLOWED": "Algorithm is forbidden by policy or classically broken.",
    "KEY_SIZE": "Key/parameter size is below the policy minimum.",
    "PARAM_SET": "Parameter set is not among the policy's recommended sets.",
    "MODE": "Cipher mode is not permitted by policy.",
    "DEPRECATED": "Mechanism is past its recommended end date, or no longer recommended for new systems.",
    "NOT_ALLOWED": "Algorithm is not on the policy's recommended list.",
    "QUANTUM_NOT_ALLOWED": "Algorithm is not quantum-safe and the policy requires PQC.",
    "WEAK_PROTOCOL": "Transport protocol version is weak or deprecated.",
}


def _occurrences(cbom: dict) -> dict[str, list]:
    out: dict[str, list] = {}
    for comp in cbom.get("components", []):
        if comp.get("type") == "cryptographic-asset":
            out[comp.get("name", "")] = (comp.get("evidence") or {}).get("occurrences") or []
    return out


def _locations(occ: list) -> list:
    locs = []
    for o in occ:
        loc = str(o.get("location", ""))
        uri = loc.split("::", 1)[-1] or loc
        phys = {"artifactLocation": {"uri": uri}}
        if o.get("line"):
            phys["region"] = {"startLine": int(o["line"])}
        locs.append({"physicalLocation": phys})
    return locs


def to_sarif(cbom: dict, result, tool_version: str = "0.1.0") -> dict:
    """Build a SARIF 2.1.0 document from a ComplianceResult (its `violations`)."""
    occ = _occurrences(cbom)
    rules: dict[str, dict] = {}
    results: list[dict] = []
    for v in result.violations:
        rid = v.kind
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": rid.title().replace("_", ""),
                "shortDescription": {"text": _RULE_HELP.get(rid, rid)},
                "defaultConfiguration": {"level": _LEVEL.get(v.severity, "warning")},
            }
        text = v.detail + (f"  [{v.reference}]" if v.reference else "")
        res = {
            "ruleId": rid,
            "level": _LEVEL.get(v.severity, "warning"),
            "message": {"text": text},
            "properties": {"asset": v.component, "policy": result.policy_name},
        }
        locs = _locations(occ.get(v.component, []))
        res["locations"] = locs or [{"physicalLocation": {"artifactLocation": {"uri": "inventory"}}}]
        results.append(res)

    return {
        "version": "2.1.0",
        "$schema": _SCHEMA,
        "runs": [{
            "tool": {"driver": {
                "name": "ShorSight",
                "informationUri": "https://github.com/BeyondShor/ShorSight",
                "version": tool_version,
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
