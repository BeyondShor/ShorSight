"""Compare two CBOMs of the same system: is the migration getting anywhere?

An inventory is a snapshot. Two of them show what matters in between: which algorithms are
new, which are gone, and how the number of places that still use quantum-vulnerable or
broken cryptography develops. In CI, ``--fail-on-new`` stops a change that adds either.
"""
from __future__ import annotations

from . import inventory, risk
from .absorb import absorb


def _snapshot(cbom: dict, config) -> dict:
    result = risk.analyze(cbom, absorb(cbom, config))
    places = {a["canonical"]: len(a["occurrences"]) for a in inventory.crypto_assets(cbom)}
    return {i["component"] if i["kind"] != "library" else i["name"]: {
                "category": i["category"], "urgent": i["urgent"], "kind": i["kind"],
                "threatened": i["category"] == "quantum" and i["quantum"] == "unsafe",
                "places": places.get(i["component"], 0),
                "cves": {c["id"] for c in i["cves"]}, "sources": set(i["sources"])}
            for i in result["items"]}


def _property(cbom: dict, name: str) -> str:
    props = (cbom.get("metadata", {}) or {}).get("properties", []) or []
    return next((p["value"] for p in props if p.get("name") == name), "")


def _tool(cbom: dict) -> str:
    tools = ((cbom.get("metadata", {}) or {}).get("tools", {}) or {}).get("components") or [{}]
    return tools[0].get("version", "")


def compare(old: dict, new: dict, config) -> dict:
    """Added, removed and changed components, with the totals before and after."""
    before, after = _snapshot(old, config), _snapshot(new, config)
    entries = []
    for name in sorted(before.keys() | after.keys()):
        a, b = before.get(name), after.get(name)
        now = b or a
        cves = sorted((b["cves"] if b else set()) - (a["cves"] if a else set()))
        entry = {"component": name, "kind": now["kind"], "category": now["category"],
                 "from": a["category"] if a else None, "to": b["category"] if b else None,
                 "placesBefore": a["places"] if a else 0, "placesAfter": b["places"] if b else 0,
                 "newSources": sorted((b["sources"] if b else set()) - (a["sources"] if a else set())),
                 "newCves": cves}
        entry["change"] = ("added" if not a else "removed" if not b else
                           "changed" if (a["category"] != b["category"] or cves
                                         or a["places"] != b["places"]) else "same")
        # worse: broken cryptography, a CVE or a quantum-vulnerable algorithm that was not there
        entry["worse"] = bool(b and (b["category"] == "acute" or b["threatened"])
                              and (not a or b["places"] > a["places"] or cves
                                   or (b["category"] == "acute" != a["category"])))
        if entry["change"] != "same":
            entries.append(entry)

    def total(snapshot: dict) -> dict:
        algorithms = [e for e in snapshot.values() if e["kind"] != "library"]
        return {"brokenPlaces": sum(e["places"] for e in algorithms if e["category"] == "acute"),
                "quantumPlaces": sum(e["places"] for e in algorithms if e["threatened"]),
                "cves": len({c for e in snapshot.values() for c in e["cves"]})}

    # a difference in the tool looks like a difference in the code, so say when it is one
    notes = []
    for label, get in (("ShorSight version", _tool), ("knowledge base revision",
                       lambda c: _property(c, "crypto:knowledgeBaseRevision"))):
        if get(old) != get(new):
            notes.append(f"{label} differs ({get(old) or 'unknown'} -> {get(new) or 'unknown'}): "
                         f"some changes may come from the scanner, not from your system")
    old_sources = {s["label"] for s in inventory.sources(old)}
    new_sources = {s["label"] for s in inventory.sources(new)}
    if old_sources != new_sources:
        notes.append("the two files cover different sources: "
                     + ", ".join(sorted(old_sources ^ new_sources)))
    return {"before": total(before), "after": total(after), "entries": entries,
            "worse": any(e["worse"] for e in entries), "notes": notes}
