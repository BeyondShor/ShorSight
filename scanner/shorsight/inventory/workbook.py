"""Export a CBOM + governance result as a multi-sheet .xlsx workbook.

`.xlsx` (not `.csv`) because the ask is a *single file with several sheets* that opens
cleanly in Excel / LibreOffice — Inventory, Libraries & Network, Compliance, Risk and
Maturity. A CSV is a single flat table and cannot hold sheets; the workbook can, so it is
a richer, shareable alternative to the HTML report.

The OOXML is written by hand with the standard library (`zipfile` + minimal XML, inline
strings) so ShorSight keeps its no-dependency, offline promise.
"""
from __future__ import annotations

import io
import zipfile
from datetime import datetime

from ..governance import inventory as inv

_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"
_CT = "http://schemas.openxmlformats.org/package/2006/content-types"


def _esc(text: str) -> str:
    out = (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
    # drop control chars XML 1.0 forbids (keep tab/newline/carriage-return)
    return "".join(c for c in out if c >= " " or c in "\t\n\r")


def _col(n: int) -> str:
    """1-indexed column number -> spreadsheet letter (1->A, 27->AA)."""
    s = ""
    while n:
        n, r = divmod(n - 1, 26)
        s = chr(65 + r) + s
    return s


def _cell(row: int, col: int, value, header: bool) -> str:
    ref = f"{_col(col)}{row}"
    style = ' s="1"' if header else ""
    if isinstance(value, bool):
        value = "yes" if value else "no"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return f'<c r="{ref}"{style}><v>{value}</v></c>'
    text = _esc("" if value is None else value)
    return f'<c r="{ref}"{style} t="inlineStr"><is><t xml:space="preserve">{text}</t></is></c>'


def _sheet_xml(rows: list[list]) -> str:
    body = []
    for ri, row in enumerate(rows, start=1):
        cells = "".join(_cell(ri, ci, v, ri == 1) for ci, v in enumerate(row, start=1))
        body.append(f'<row r="{ri}">{cells}</row>')
    return (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<worksheet xmlns="{_MAIN}"><sheetData>{"".join(body)}</sheetData></worksheet>')


_STYLES = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
           f'<styleSheet xmlns="{_MAIN}">'
           '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
           '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
           '<fills count="2"><fill><patternFill patternType="none"/></fill>'
           '<fill><patternFill patternType="gray125"/></fill></fills>'
           '<borders count="1"><border/></borders>'
           '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
           '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
           '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>'
           '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
           '</styleSheet>')


def _xlsx(sheets: list[tuple[str, list[list]]]) -> bytes:
    """Assemble named sheets (each a list of rows) into .xlsx bytes."""
    content_types = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
                     f'<Types xmlns="{_CT}">',
                     '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
                     '<Default Extension="xml" ContentType="application/xml"/>',
                     '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
                     '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>']
    sheet_tags, wb_rels, sheet_files = [], [], []
    for i, (name, rows) in enumerate(sheets, start=1):
        content_types.append(f'<Override PartName="/xl/worksheets/sheet{i}.xml" '
                             'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>')
        sheet_tags.append(f'<sheet name="{_esc(name)[:31]}" sheetId="{i}" r:id="rId{i}"/>')
        wb_rels.append(f'<Relationship Id="rId{i}" '
                       f'Type="{_REL}/worksheet" Target="worksheets/sheet{i}.xml"/>')
        sheet_files.append((f"xl/worksheets/sheet{i}.xml", _sheet_xml(rows)))
    content_types.append("</Types>")
    styles_rid = len(sheets) + 1
    wb_rels.append(f'<Relationship Id="rId{styles_rid}" Type="{_REL}/styles" Target="styles.xml"/>')

    workbook = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                f'<workbook xmlns="{_MAIN}" xmlns:r="{_REL}"><sheets>{"".join(sheet_tags)}</sheets></workbook>')
    root_rels = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                 f'<Relationships xmlns="{_PKG_REL}">'
                 f'<Relationship Id="rId1" Type="{_REL}/officeDocument" Target="xl/workbook.xml"/></Relationships>')
    wb_rels_xml = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   f'<Relationships xmlns="{_PKG_REL}">{"".join(wb_rels)}</Relationships>')

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "".join(content_types))
        z.writestr("_rels/.rels", root_rels)
        z.writestr("xl/workbook.xml", workbook)
        z.writestr("xl/_rels/workbook.xml.rels", wb_rels_xml)
        z.writestr("xl/styles.xml", _STYLES)
        for path, xml in sheet_files:
            z.writestr(path, xml)
    return buf.getvalue()


# --- sheet builders -------------------------------------------------------------------

def _inventory_rows(cbom: dict) -> list[list]:
    rows = [["Algorithm", "Primitive", "Family", "Classical", "Quantum", "Parameter set",
             "Mode", "Confidence", "Sources", "Libraries", "OID", "Rationale"]]
    for a in inv.crypto_assets(cbom):
        rows.append([a["canonical"], a["primitive"], a["family"], a["classical"], a["quantum"],
                     a["parameterSet"] if a["parameterSet"] is not None else "", a["mode"],
                     a["confidence"], ", ".join(a["sources"]), ", ".join(a["libraries"]),
                     a["oid"], a["rationale"]])
    return rows


def _libraries_and_sinks(cbom: dict) -> list[list]:
    import json
    vulns_by_ref: dict = {}
    for v in cbom.get("vulnerabilities", []) or []:
        rat = (v.get("ratings") or [{}])[0]
        for a in v.get("affects", []) or []:
            vulns_by_ref.setdefault(a.get("ref"), []).append(
                {"id": v.get("id", ""), "severity": rat.get("severity", "unknown")})

    # which algorithms each library provides, from the CycloneDX dependency graph
    names_by_ref = {c.get("bom-ref"): c.get("name", "") for c in cbom.get("components", []) or []}
    provides_by_ref: dict = {}
    for entry in cbom.get("dependencies", []) or []:
        supplied = [names_by_ref.get(r, r) for r in entry.get("provides", []) or []]
        if supplied:
            provides_by_ref[entry.get("ref")] = sorted(supplied)

    rows = [["Library", "Version", "Scope", "Version precision", "Provides",
             "CVEs", "Worst severity"]]
    for c in cbom.get("components", []) or []:
        if c.get("type") != "library":
            continue
        m = {p["name"]: p["value"] for p in c.get("properties", []) or []}
        cves = vulns_by_ref.get(c.get("bom-ref"), [])
        sev = next((s for s in ("critical", "high", "medium", "low")
                    if any(v["severity"] == s for v in cves)), "" if not cves else "unknown")
        rows.append([c.get("name", ""), c.get("version", ""), m.get("crypto:dependencyScope", ""),
                     m.get("crypto:versionPrecision", ""),
                     ", ".join(provides_by_ref.get(c.get("bom-ref"), [])),
                     ", ".join(v["id"] for v in cves), sev])

    rows.append([])
    rows.append(["Network sinks", "Library", "Source", "Location", "Line", "Note"])
    for p in (cbom.get("metadata", {}) or {}).get("properties", []) or []:
        if p.get("name") != "crypto:sink":
            continue
        try:
            o = json.loads(p["value"])
        except (ValueError, TypeError):
            o = {"symbol": p["value"]}
        rows.append([o.get("symbol", ""), o.get("library", ""), o.get("source", ""),
                     o.get("location", ""), o.get("line", ""), o.get("note", "")])
    for a in inv.crypto_assets(cbom):
        if not a.get("sink"):
            continue
        occ = a.get("occurrences") or []
        loc = str(occ[0]) if occ else ""
        parts = loc.split("::")
        rows.append([a["name"], (a["libraries"][0] if a["libraries"] else ""),
                     (a["sources"][0] if a["sources"] else (parts[0] if len(parts) > 1 else "")),
                     ("::".join(parts[1:]) if len(parts) > 1 else loc), "",
                     "cryptographic asset at a network boundary"])
    return rows


def _compliance_rows(gov: dict) -> list[list]:
    c = gov.get("compliance", {}) or {}
    rows = [["Policy", c.get("policy", ""), "Compliant" if c.get("compliant") else "Violations",
             f"{c.get('checked', 0)} algorithms checked"], []]
    rows.append(["Violations"])
    rows.append(["Component", "Kind", "Severity", "Detail", "Reference", "Sources"])
    for v in c.get("violations", []) or []:
        rows.append([v.get("component", ""), v.get("kind", ""), v.get("severity", ""),
                     v.get("detail", ""), v.get("reference", ""), ", ".join(v.get("sources", []) or [])])
    if c.get("waived"):
        rows += [[], ["Accepted waivers"],
                 ["Component", "Kind", "Justification", "Expires", "Approved by"]]
        for w in c["waived"]:
            rows.append([w.get("component", ""), w.get("kind", ""), w.get("reason", ""),
                         w.get("expires", ""), w.get("approved_by", "")])
    if c.get("advisories"):
        rows += [[], ["Policy notes (do not affect compliance)"], ["Component", "Note", "Reference"]]
        for a in c["advisories"]:
            rows.append([a.get("component", ""), a.get("detail", ""), a.get("reference", "")])
    if c.get("timeline"):
        rows += [[], ["Migration timeline"], ["Year", "Kind", "Component", "Detail"]]
        for t in c["timeline"]:
            rows.append([t.get("year", ""), t.get("kind", ""), t.get("component", ""), t.get("detail", "")])
    if c.get("recommendations"):
        rows += [[], ["Advisory CVEs (not policy violations)"],
                 ["CVE", "Severity", "Libraries", "Affects", "CWEs", "Sources"]]
        for r in c["recommendations"]:
            rows.append([r.get("id", ""), r.get("severity", ""), ", ".join(r.get("libraries", []) or []),
                         ", ".join(r.get("components", []) or []), ", ".join(r.get("cwes", []) or []),
                         ", ".join(r.get("sources", []) or [])])
    return rows


def _risk_rows(gov: dict) -> list[list]:
    r = gov.get("risk", {}) or {}
    b = r.get("buckets", {}) or {}
    p = r.get("params", {}) or {}
    rows = [["Risk analysis (BSI-Standard 200-3, urgency after Mosca)"],
            ["Acute", b.get("acute", 0), "Quantum", b.get("quantum", 0), "None", b.get("none", 0),
             "CRQC year (Z)", p.get("crqcYear", ""), "signatures", p.get("crqcYearSignatures", ""), "late case", p.get("crqcYearLate", "")], []]

    rows.append(["Findings by risk"])
    rows.append(["Object", "Use", "Risk", "Urgent", "Tipping year (now + X + Y)", "Finish by",
                 "Start by", "Deadline set by", "Policy recommends until", "Exposure", "Migration",
                 "CVEs", "Reason"])
    for i in r.get("items", []) or []:
        rows.append([i.get("component", ""), i.get("role", ""), i.get("category", ""),
                     "yes" if i.get("urgent") else "no", i.get("tippingYear") or "",
                     i.get("deadlineYear") or "", i.get("startByYear") or "",
                     i.get("deadlineBasis") or "", i.get("policyUntil") or "", i.get("exposure", ""),
                     "pqc-only, but still found" if i.get("statusConflict") else i.get("migrationStatus", ""),
                     ", ".join(c.get("id", "") for c in i.get("cves", []) or []),
                     " ".join(x for x in (i.get("summary", ""), i.get("mosca", "")) if x)])

    rows += [[]]
    rows.append(["Risk objects (algorithm × asset)"])
    rows.append(["Object", "Asset", "Regime", "Classical", "Quantum", "Impact", "Impact state",
                 "Urgency", "Risk category", "Treatment", "Treatment details", "Decided by",
                 "Migration", "Vendor-dependent"])
    rm = r.get("riskMatrix", {}) or {}
    for regime in ("acute", "quantum"):
        for cell in (rm.get(regime, {}) or {}).get("cells", []) or []:
            for t in cell.get("tuples", []) or []:
                rows.append([t.get("component", ""), t.get("asset", ""), regime, t.get("classical", ""),
                             t.get("quantum", ""), t.get("impactLevel", ""), t.get("impactState", ""),
                             t.get("urgency", ""), t.get("category", ""), t.get("treatment", ""),
                             t.get("treatmentNote", ""), t.get("decidedBy", ""),
                             t.get("migrationStatus", ""), bool(t.get("vendorDependency"))])

    rows += [[], ["Per-asset impact assessment"],
             ["Asset", "Kind", "Owner", "Risk owner", "Data Classification", "Criticality",
              "Shelf-life X", "Migration Y", "Confidentiality", "Integrity", "Authenticity",
              "Non-repudiation", "Economic damage", "Impact state", "Deadline"]]
    for a in r.get("assets", []) or []:
        so = a.get("securityObjectives", {}) or {}
        rows.append([a.get("asset", ""), a.get("kind", ""), a.get("owner", ""), a.get("riskOwner", ""),
                     a.get("dataClassification", ""), a.get("criticality", ""), a.get("shelfLifeYears", ""),
                     a.get("migrationYears", ""), so.get("confidentiality", ""), so.get("integrity", ""),
                     so.get("authenticity", ""), so.get("nonRepudiation", ""),
                     a.get("economicDamage", "") if a.get("economicDamage") is not None else "",
                     a.get("impactState", ""), a.get("deadlineYear", "") or ""])

    if r.get("unknowns"):
        rows += [[], ["Manual unknowns (placed in quantum risk)"], ["Label", "Info", "Asset", "Urgent"]]
        for u in r["unknowns"]:
            rows.append([u.get("label", ""), u.get("info", ""), u.get("asset", ""),
                         "yes" if u.get("urgent") else "no"])
    return rows


def _maturity_rows(gov: dict) -> list[list]:
    m = gov.get("camm", {}) or {}
    rows = [["Crypto-Agility Maturity (CAMM)"],
            ["Level", m.get("level", ""), m.get("levelName", ""),
             f"{m.get('metCount', 0)}/{m.get('total', 0)} requirements met"], [],
            ["Requirement", "Name", "Level", "Category", "Status", "Note"]]
    for req in m.get("requirements", []) or []:
        rows.append([req.get("id", ""), req.get("name", ""), req.get("level", ""),
                     req.get("category", ""), req.get("status", ""), req.get("note", "")])
    return rows


def build_workbook(cbom: dict, governance: dict | None = None) -> bytes:
    """Assemble the full export workbook from a CBOM and (optional) governance result."""
    sheets: list[tuple[str, list[list]]] = [
        ("Inventory", _inventory_rows(cbom)),
        ("Libraries & Network", _libraries_and_sinks(cbom)),
    ]
    if governance:
        sheets += [("Compliance", _compliance_rows(governance)),
                   ("Risk", _risk_rows(governance)),
                   ("Maturity", _maturity_rows(governance))]
    # a small cover sheet documents provenance
    tool = (((cbom.get("metadata", {}) or {}).get("tools", {}) or {}).get("components", [{}]) or [{}])[0]
    target = ((cbom.get("metadata", {}) or {}).get("component", {}) or {}).get("name", "target")
    cover = [["ShorSight export"], ["Target", target],
             ["Tool", f"{tool.get('name', 'ShorSight')} {tool.get('version', '')}".strip()],
             ["Generated", datetime.now().strftime("%Y-%m-%d %H:%M")],
             ["Sheets", ", ".join(n for n, _ in sheets)]]
    for entry in inv.coverage(cbom):
        cover += [[], [f"Coverage of {entry.get('source', '')}"]]
        for label, key in (("Parsed", "parsed"), ("Read as text", "heuristic"), ("Not read", "skipped")):
            counts = entry.get(key)
            if isinstance(counts, dict) and counts:
                cover.append([label, ", ".join(f"{n} {k}" for n, k in sorted(counts.items()))])
    return _xlsx([("Overview", cover), *sheets])
