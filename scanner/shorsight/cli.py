"""Command-line interface: `shorsight scan <path|git-url>`."""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter

from . import __version__
from .assessment import assess
from .cbom import build_cbom
from .coverage import describe
from .governance.interview import SECTIONS as INTERVIEW_SECTIONS
from .progress import Progress
from .scanner import scan_targets


class CliError(Exception):
    """A user-facing error: reported as `error: …` on stderr, never as a traceback.

    Anything the operator can mistype — a config path, an output directory, a busy port —
    fails through this, so a wrong argument reads as a message instead of a stack dump."""


def _write_text(path: str, text: str, what: str = "file") -> None:
    """Write `text` to `path`, turning an unwritable path into a `CliError`."""
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    except OSError as e:
        raise CliError(f"cannot write {what} to {path}: {e.strerror or e}") from e


def _read_cbom(path: str) -> dict:
    """Load a CBOM JSON file, reporting a missing/malformed file as a `CliError`."""
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except OSError as e:
        raise CliError(f"cannot read {path}: {e.strerror or e}") from e
    except ValueError as e:
        raise CliError(f"{path} is not valid JSON: {e}") from e


def cve_url(cid: str) -> str:
    """Canonical advisory URL for a vulnerability id (CVE → NVD, else OSV)."""
    return (f"https://nvd.nist.gov/vuln/detail/{cid}"
            if cid.upper().startswith("CVE-") else f"https://osv.dev/vulnerability/{cid}")


def cwe_url(cwe: str) -> str:
    """MITRE definition URL for a CWE id like 'CWE-327' or '327' ('' if not numeric)."""
    n = re.sub(r"\D", "", cwe or "")
    return f"https://cwe.mitre.org/data/definitions/{n}.html" if n else ""


def _summary(findings, assessment=None, scanned_sources=None) -> str:
    # de-duplicate to distinct algorithms so counts match the inventory view
    distinct = {f.algorithm.canonical: f.algorithm
                for f in findings if f.algorithm is not None}
    quantum = Counter(a.quantum.value for a in distinct.values())
    classical = Counter(a.classical.value for a in distinct.values())
    algorithms = sorted(distinct)
    # crypto libraries only — exclude pure network sinks (fetch/axios/socket …)
    libs = sorted({f.library for f in findings
                   if f.library and not (f.is_sink and f.algorithm is None)})
    sinks = [f for f in findings if f.is_sink]

    sources = {s["label"]: s.get("kind", "local") for s in (scanned_sources or [])}
    for f in findings:
        if f.location.source:
            sources.setdefault(f.location.source, f.location.source_kind or "local")

    lines = ["", "=== Crypto inventory summary ==="]
    if sources:
        lines.append(f"sources             : {len(sources)} "
                     + ", ".join(f"{src} ({k})" for src, k in sorted(sources.items())))
    covered = [s["coverage"] for s in scanned_sources or [] if s.get("coverage")]
    lines += describe(covered)
    if any(c["skipped"] for c in covered):
        lines.append("  -> files listed as NOT read may contain cryptography that is missing here")
    lines.append(f"distinct algorithms : {len(algorithms)}")
    lines.append(f"  quantum-safe      : {quantum.get('safe', 0)}")
    lines.append(f"  quantum-unsafe    : {quantum.get('unsafe', 0)}")
    lines.append(f"  quantum-unknown   : {quantum.get('unknown', 0)}")
    lines.append(f"  classical broken  : {classical.get('broken', 0)}")
    lines.append(f"  classical weak    : {classical.get('weak', 0)}")
    lines.append(f"libraries detected  : {len(libs)} ({', '.join(libs) or '-'})")
    lines.append(f"sinks (network I/O) : {len(sinks)}")
    if algorithms:
        lines.append("algorithms          : " + ", ".join(algorithms))

    if assessment is not None:
        lines.append("")
        lines.append("--- assessment ---")
        if assessment.cwe_details:
            lines.append("weaknesses (CWE):")
            for cid, d in sorted(assessment.cwe_details.items()):
                lines.append(f"  {cid}: {d.name}")
        else:
            lines.append("weaknesses (CWE)    : none from detected algorithms")
        if assessment.online:
            cves = assessment.all_cves()
            lines.append(f"CVEs ({assessment.source.upper()})         : {len(cves)} "
                         f"(worst severity: {assessment.worst_severity()})")
            for la in assessment.libraries:
                if la.cves:
                    ids = ", ".join(c.id for c in la.cves[:5])
                    more = "" if len(la.cves) <= 5 else f" (+{len(la.cves) - 5})"
                    ver = f"@{la.version}" if la.version else " (version unknown)"
                    lines.append(f"  {la.library}{ver}: {ids}{more}")
        else:
            lines.append("CVEs                : skipped (run with --assess for live lookup)")
        for note in assessment.notes:
            lines.append(f"note: {note}")
    return "\n".join(lines)


def cmd_scan(args: argparse.Namespace) -> int:
    languages = {args.language} if args.language else None
    bar = Progress(enabled=False if args.no_progress else None)
    try:
        with bar:
            result = scan_targets(args.targets, languages=languages, progress=bar)
    except (RuntimeError, FileNotFoundError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    # Ctrl-C propagates: `with bar` erases the bar on the way out and main() reports it.
    return _emit_cbom(args, result, unit="files")


def _emit_cbom(args: argparse.Namespace, result, unit: str = "files") -> int:
    """Shared tail for scan/netscan: assess -> CBOM -> write/print -> validate -> summary."""
    assessment = assess(result, online=args.assess, source=args.cve_source,
                        refresh=getattr(args, "refresh_cves", False))
    cbom = build_cbom(result.findings, result.target_name, tool_version=__version__,
                      assessment=assessment, sources=result.sources)
    # optional: stamp the governance.json overlay (owner, data classification, migration
    # status, vendor dependency) into the CBOM so the export is a complete MV-CBOM record.
    if getattr(args, "config", None):
        from .governance import enrich_cbom
        cbom = enrich_cbom(cbom, _load_governance(args.config))
    text = json.dumps(cbom, indent=2 if args.pretty else None, ensure_ascii=False)

    if args.output:
        _write_text(args.output, text, what="CBOM")
        print(f"wrote CBOM -> {args.output} "
              f"({result.files_scanned} {unit}, {len(cbom['components'])} components)")
    else:
        print(text)

    if args.validate:
        from .cbom.validate import validate_cbom
        errors = validate_cbom(cbom)
        if errors:
            print(f"CBOM INVALID: {len(errors)} schema violation(s):", file=sys.stderr)
            for e in errors[:25]:
                print(f"  - {e}", file=sys.stderr)
        else:
            print("CBOM valid (CycloneDX 1.7)", file=sys.stderr)

    if args.summary:
        print(_summary(result.findings, assessment, result.sources), file=sys.stderr)
    for err in result.errors:
        print(f"warning: {err}", file=sys.stderr)
    return 0


def _authorization_gate(targets: list[str], specs, assume_yes: bool) -> bool:
    """Print the active-scan warning and require an explicit acknowledgement.

    Active scanning connects to and enumerates live services; unlike a file/repo scan
    it reaches out onto the network, so it is gated behind a visible confirmation. In a
    non-interactive session the gate can only be passed with ``--yes``."""
    line = "=" * 62
    print(line, file=sys.stderr)
    print("  ACTIVE NETWORK SCAN — authorization required", file=sys.stderr)
    print(line, file=sys.stderr)
    print("  ShorSight is about to actively probe:", file=sys.stderr)
    for spec in specs:
        extra = f"   ({spec.address_count} addresses)" if spec.is_range else ""
        print(f"    - {spec.raw}{extra}", file=sys.stderr)
    print("  This connects to and enumerates live SSH/TLS services.", file=sys.stderr)
    print("  Only scan systems you own or are explicitly authorized to", file=sys.stderr)
    print("  test. Unauthorized scanning may be illegal in your", file=sys.stderr)
    print("  jurisdiction.", file=sys.stderr)
    print(line, file=sys.stderr)
    if assume_yes:
        print("  proceeding (--yes)", file=sys.stderr)
        return True
    if not sys.stdin.isatty():
        print("error: refusing to scan without confirmation; pass --yes to authorize "
              "in a non-interactive session.", file=sys.stderr)
        return False
    try:
        answer = input("  I am authorized to scan these targets. Proceed? [y/N] ")
    except (EOFError, KeyboardInterrupt):
        print(file=sys.stderr)
        return False
    return answer.strip().lower() in ("y", "yes")


def cmd_netscan(args: argparse.Namespace) -> int:
    from .network import scan_endpoints, to_scan_result
    from .network.discovery import MAX_ADDRESSES, local_cidr, parse_target

    targets = list(args.targets)
    if getattr(args, "local", False):
        cidr = local_cidr()
        if not cidr:
            print("error: could not determine the local network for --local", file=sys.stderr)
            return 2
        print(f"--local: detected local network {cidr}", file=sys.stderr)
        targets.append(cidr)
    if not targets:
        print("error: no targets given (pass host:port / CIDR / host, or --local)",
              file=sys.stderr)
        return 2

    specs = [parse_target(t) for t in targets]
    for s in specs:
        if s.error:
            print(f"error: {s.error}", file=sys.stderr)
            return 2
    # blast-radius guardrail: refuse anything larger than a /16 unless explicitly forced
    oversized = [s for s in specs if s.address_count > MAX_ADDRESSES]
    if oversized and not args.yes:
        big = ", ".join(f"{s.raw} ({s.address_count} addresses)" for s in oversized)
        print(f"error: target too large: {big}. Narrow the range or pass --yes to force.",
              file=sys.stderr)
        return 2

    if not _authorization_gate(targets, specs, args.yes):
        print("aborted.", file=sys.stderr)
        return 1

    scan = scan_endpoints(targets, use_tools=not args.no_tools, use_nmap=not args.no_nmap)
    print(f"discovered {scan.discovered} service(s); enumerated {len(scan.endpoints)}",
          file=sys.stderr)
    if not scan.findings:
        for err in scan.errors:
            print(f"warning: {err}", file=sys.stderr)
        print("no crypto endpoints found.", file=sys.stderr)
    result = to_scan_result(scan, "netscan")
    return _emit_cbom(args, result, unit="endpoints")


def cmd_validate(args: argparse.Namespace) -> int:
    from .cbom.validate import validate_cbom
    doc = _read_cbom(args.file)
    errors = validate_cbom(doc)
    if errors:
        print(f"INVALID: {len(errors)} schema violation(s):", file=sys.stderr)
        for e in errors[:50]:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print(f"VALID: {args.file} conforms to CycloneDX 1.7")
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    from .governance import run
    from .inventory import build_workbook
    cbom = _read_cbom(args.file)
    cfg = _load_governance(args.config)
    governance = run(cbom, cfg).to_dict() if cbom.get("components") is not None else None
    data = build_workbook(cbom, governance)
    try:
        with open(args.output, "wb") as fh:
            fh.write(data)
    except OSError as e:
        raise CliError(f"cannot write workbook to {args.output}: {e.strerror or e}") from e
    sheets = "Overview, Inventory, Libraries & Network" + (
        ", Compliance, Risk, Maturity" if governance else "")
    print(f"wrote workbook -> {args.output} ({sheets})")
    return 0


def cmd_merge(args: argparse.Namespace) -> int:
    from .cbom.merge import merge_cboms
    cboms = [_read_cbom(path) for path in args.files]
    merged = merge_cboms(cboms)
    text = json.dumps(merged, indent=2, ensure_ascii=False)
    if args.output:
        _write_text(args.output, text, what="merged CBOM")
        print(f"wrote merged CBOM -> {args.output} ({len(merged['components'])} components)")
    else:
        print(text)
    return 0


def cmd_policy_init(args: argparse.Namespace) -> int:
    from .governance import save_config, starter_config
    cfg = starter_config("blank" if args.standard == "blank" else "tr-02102")
    try:
        save_config(args.output, cfg)
    except OSError as e:
        raise CliError(f"cannot write {args.output}: {e.strerror or e}") from e
    print(f"wrote {args.output} (policy template: {args.standard})")
    return 0


def _load_governance(config_path):
    """Load a governance.json, or the built-in BSI TR-02102 template when none is given."""
    from .governance import default_config, load_config
    if not config_path:
        return default_config("tr-02102")
    try:
        cfg = load_config(config_path)
    except OSError as e:
        raise CliError(f"cannot read config {config_path}: {e.strerror or e}\n"
                       "       create one with: shorsight policy init -o governance.json") from e
    except ValueError as e:
        raise CliError(f"config {config_path} is not valid JSON: {e}") from e
    _warn_stale_policy(cfg, config_path)
    return cfg


def _warn_stale_policy(cfg, config_path) -> None:
    from .governance import stale_policy
    stale = stale_policy(cfg)
    if stale:
        print(f"note: {config_path} embeds an older BSI TR-02102 policy (revision {stale[0]}; "
              f"bundled: {stale[1]}). Update it with: shorsight policy update --config "
              f"{config_path}", file=sys.stderr)


def cmd_policy_update(args: argparse.Namespace) -> int:
    """Swap the embedded policy for the bundled TR-02102 template, keeping the rest."""
    from .governance import load_config, refresh_policy, save_config, stale_policy
    try:
        cfg = load_config(args.config)
    except OSError as e:
        raise CliError(f"cannot read config {args.config}: {e.strerror or e}") from e
    except ValueError as e:
        raise CliError(f"config {args.config} is not valid JSON: {e}") from e
    stale = stale_policy(cfg)
    if stale is None and not args.force:
        print(f"{args.config}: policy is current or custom — nothing to do "
              "(--force replaces a custom policy with the TR-02102 template)")
        return 0
    refresh_policy(cfg)
    try:
        save_config(args.config, cfg)
    except OSError as e:
        raise CliError(f"cannot write {args.config}: {e.strerror or e}") from e
    print(f"updated policy in {args.config} -> BSI TR-02102 revision "
          f"{cfg.policy.get('revision')} (assets, treatments, waivers and CAMM answers kept)")
    return 0


class _VersionAction(argparse.Action):
    """Like action="version", but keeps the line breaks (argparse re-wraps that text)."""

    def __call__(self, parser, namespace, values, option_string=None):
        print(_version_string())
        parser.exit()


def _version_string() -> str:
    """Tool version plus the dated state of the bundled knowledge base and policy."""
    import json as _json
    from importlib import resources

    from .knowledge.base import default_knowledge_base
    try:
        pol = _json.loads(resources.files("shorsight.knowledge.data")
                          .joinpath("policy_tr02102.json").read_text("utf-8"))
        sources = ", ".join(f"{x['id']} {x.get('version') or x.get('date', '')}".strip()
                            for x in pol.get("sources", []))
        policy = f"\npolicy {pol.get('name', '')} revision {pol.get('revision', '?')} ({sources})"
    except (OSError, ValueError, KeyError):
        policy = ""
    return (f"shorsight {__version__}\nknowledge base revision "
            f"{default_knowledge_base().revision or '?'}{policy}")


def cmd_compliance(args: argparse.Namespace) -> int:
    from .governance import run
    cbom = _read_cbom(args.file)
    cfg = _load_governance(args.config)
    from .governance import compliance as _compliance
    cr = _compliance.check(cbom, cfg.policy, waivers=getattr(cfg, "waivers", []))
    res = run(cbom, cfg).compliance

    # SARIF for CI code-scanning (alongside the human verdict)
    if getattr(args, "sarif", None):
        from .governance.sarif import to_sarif
        _write_text(args.sarif, json.dumps(to_sarif(cbom, cr, __version__), indent=2),
                    what="SARIF")
        print(f"wrote SARIF -> {args.sarif}")

    waived = res.get("waived") or []
    wsfx = (f" with {len(waived)} accepted waiver(s)" if waived else "")
    if res["compliant"]:
        print(f"COMPLIANT against {res['policy']}{wsfx} ({res['checked']} algorithms checked)")
        rc = 0
    else:
        print(f"NON-COMPLIANT against {res['policy']}: {len(res['violations'])} violation(s) "
              f"of {res['checked']} algorithms{wsfx}", file=sys.stderr)
        for v in res["violations"]:
            srcs = ", ".join(v["sources"]) if v["sources"] else "-"
            ref = f"  ⟶ {v['reference']}" if v.get("reference") else ""
            print(f"  [{v['kind']}] {v['component']}: {v['detail']}  ({srcs}){ref}", file=sys.stderr)
        rc = 1

    advisories = res.get("advisories") or []
    if advisories:
        print(f"\nPolicy notes (do not affect compliance): {len(advisories)}")
        for a in advisories:
            print(f"  {a['component']}: {a['detail']}")

    timeline = res.get("timeline") or []
    if timeline:
        print(f"\nMigration timeline (dated transitions): {len(timeline)}")
        for t in timeline:
            print(f"  by {t['year']}: {t['component']} — {t['detail']}")

    # advisory CVEs — separate from the policy verdict; they don't affect the exit code
    recs = res.get("recommendations") or []
    if recs:
        print(f"\nRecommendations (advisory, NOT policy violations): {len(recs)} known CVE(s) "
              "in the libraries you use.")
        print("These come from the dependency, not the policy — open each and verify whether "
              "your version/usage is actually affected before acting.")
        for r in recs:
            print(f"  [{r['severity']}] {r['id']} in {', '.join(r['libraries'])} "
                  f"→ provides {', '.join(r['components'])}")
            print(f"      CVE: {cve_url(r['id'])}")
            for w in r["cwes"]:
                print(f"      {w}: {cwe_url(w)}")
    return rc


def _interview_config(args):
    """Load the governance.json an interview will edit, creating it if it is new.

    An interview always has a file to write to: without --config it would have nowhere
    to put the answers, so that is an error rather than a silent no-op."""
    if not getattr(args, "config", None):
        raise CliError("an interview needs a config file to write to — pass "
                       "--config governance.json (create one with: shorsight policy init)")
    import os
    if not os.path.exists(args.config):
        from .governance import default_config
        print(f"{args.config} does not exist yet — starting from the "
              "BSI TR-02102 template.", file=sys.stderr)
        return default_config("tr-02102")
    return _load_governance(args.config)


def _save_interview(args, cbom, cfg, report) -> int:
    """Persist an interview: the governance.json always, an enriched CBOM on request."""
    from .governance import save_config
    try:
        save_config(args.config, cfg)
    except OSError as e:
        raise CliError(f"cannot write {args.config}: {e.strerror or e}") from e
    print(f"\nwrote {args.config} ({report['answered']} answer(s) recorded)")
    if getattr(args, "write_cbom", None):
        from .governance import enrich_cbom
        enriched = enrich_cbom(cbom, cfg)
        _write_text(args.write_cbom, json.dumps(enriched, indent=2, ensure_ascii=False),
                    what="enriched CBOM")
        print(f"wrote enriched CBOM -> {args.write_cbom}")
    return 130 if report["aborted"] else 0


def cmd_enrich(args: argparse.Namespace) -> int:
    """Stamp the governance.json overlay into a CBOM, so the document stands on its own."""
    from .governance import enrich_cbom
    cbom = _read_cbom(args.file)
    enriched = enrich_cbom(cbom, _load_governance(args.config))
    text = json.dumps(enriched, indent=2, ensure_ascii=False)
    if args.output:
        _write_text(args.output, text, what="enriched CBOM")
        added = (len(json.dumps(enriched)) - len(json.dumps(cbom)))
        print(f"wrote enriched CBOM -> {args.output} (+{added} bytes of governance)")
    else:
        print(text)
    return 0


def cmd_risk(args: argparse.Namespace) -> int:
    from .governance import run
    cbom = _read_cbom(args.file)
    if getattr(args, "interview", False):
        from .governance.interview import risk_interview
        cfg = _interview_config(args)
        report = risk_interview(cbom, cfg, only=args.only)
        return _save_interview(args, cbom, cfg, report)
    res = run(cbom, _load_governance(args.config)).risk
    p, b, done = res["params"], res["buckets"], res["progress"]
    print(f"=== Risk (Mosca) — CRQC {p['crqcYear']} (signatures {p['crqcYearSignatures']}, "
          f"late case {p['crqcYearLate']}), migration {p['migrationYears']}y ===")
    print(f"acute={b['acute']}  quantum={b['quantum']}  none={b['none']}"
          + (f"  (of the quantum risks, {done['mitigated']} mitigated)" if done["mitigated"] else ""))
    for i in res["items"]:
        if i["category"] == "none":
            continue
        flag = "ACUTE" if i["category"] == "acute" else ("QUANTUM!" if i["urgent"] else "quantum")
        wire = " (network)" if i["exposure"] == "network" else ""
        print(f"  [{flag}] {i['component']}{wire}: {i['summary']}")
        if i["cves"]:
            print("        " + ", ".join(f"{c['id']} ({c['severity']})" for c in i["cves"]))
        if i.get("mosca"):
            print(f"        {i['mosca']}")
        if i["category"] == "quantum" and i["deadlineYear"]:
            when = "now" if i["overdue"] else f"by {i['deadlineYear']}"
            policy = f", the policy recommends it until {i['policyUntil']}" if i["policyUntil"] else ""
            print(f"        Finish {when}{policy}.")
    for u in res["unknowns"]:
        print(f"  [quantum] (unknown) {u['label']}: {u['summary']}")
        if u.get("mosca"):
            print(f"        {u['mosca']}")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    from .governance.diff import compare
    res = compare(_read_cbom(args.old), _read_cbom(args.new), _load_governance(args.config))
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        for note in res["notes"]:
            print(f"note: {note}")
        for key, label in (("brokenPlaces", "places with broken or weak crypto"),
                           ("quantumPlaces", "places with quantum-vulnerable crypto"),
                           ("cves", "open library CVEs")):
            a, b = res["before"][key], res["after"][key]
            print(f"{label:<38}: {a} -> {b}" + (f" ({b - a:+d})" if a != b else ""))
        for e in res["entries"]:
            sign = {"added": "+", "removed": "-"}.get(e["change"], "~")
            moved = f"{e['from']} -> {e['to']}, " if e["change"] == "changed" and e["from"] != e["to"] else ""
            detail = (", ".join(e["newCves"]) if e["newCves"] else
                      f"{e['placesBefore']} -> {e['placesAfter']} places")
            print(f"  {sign} {e['component']} [{e['category']}] {moved}{detail}"
                  + ("  <- new risk" if e["worse"] else ""))
        if not res["entries"]:
            print("no differences")
    return 1 if args.fail_on_new and res["worse"] else 0


def _print_camm(res) -> None:
    print(f"=== CAMM maturity: Level {res['level']} — {res['levelName']} "
          f"({res['metCount']}/{res['total']} requirements met) ===")
    for c, v in res["categories"].items():
        print(f"  {c}: {v['met']}/{v['total']}")
    if res["gaps"]:
        print(f"  to reach Level {res['nextLevel']}, address:")
        for g in res["gaps"]:
            auto = "  (tool-evidenced — answer it by hand with --interview --all)" \
                if g.get("auto") else ""
            print(f"    {g['id']} {g['name']} [{g['category']}] — {g['status']}{auto}")


def cmd_camm(args: argparse.Namespace) -> int:
    from .governance import run
    cbom = _read_cbom(args.file)
    if getattr(args, "interview", False):
        from .governance.interview import camm_interview
        cfg = _interview_config(args)
        report = camm_interview(cbom, cfg, include_auto=args.all)
        rc = _save_interview(args, cbom, cfg, report)
        print(f"CAMM: Level {report['levelBefore']} -> {report['levelAfter']}, "
              f"{report['metBefore']} -> {report['metAfter']} of {report['total']} met\n")
        # the level is staged: every requirement of a level must be met, so say plainly
        # what still blocks the next one rather than leaving an unexplained number.
        _print_camm(run(cbom, cfg).camm)
        return rc
    _print_camm(run(cbom, _load_governance(args.config)).camm)
    return 0


def cmd_govern(args: argparse.Namespace) -> int:
    from .governance import run
    cbom = _read_cbom(args.file)
    res = run(cbom, _load_governance(args.config))
    d = res.to_dict()
    if args.output:
        _write_text(args.output, json.dumps(d, indent=2, ensure_ascii=False),
                    what="governance result")
        print(f"wrote governance result -> {args.output}")
    c, r, cm = d["compliance"], d["risk"], d["camm"]
    print("=== Governance summary ===")
    print(f"  Compliance : {'OK' if c['compliant'] else str(len(c['violations'])) + ' violation(s)'} "
          f"({c['policy']})")
    print(f"  Risk       : acute={r['buckets']['acute']} quantum={r['buckets']['quantum']} "
          f"none={r['buckets']['none']} (CRQC {r['params']['crqcYear']})")
    print(f"  CAMM       : Level {cm['level']} ({cm['levelName']})")
    return 1 if (not c["compliant"] or r["buckets"]["acute"]) else 0


def cmd_serve(args: argparse.Namespace) -> int:
    import errno

    from .inventory.server import serve
    try:
        serve(host=args.host, port=args.port, open_browser=not args.no_browser)
    except OSError as e:
        if e.errno == errno.EADDRINUSE:
            raise CliError(
                f"port {args.port} is already in use — another ShorSight (or some other "
                f"program) is listening on it.\n"
                f"       Either stop it, or pick a free port: "
                f"shorsight serve --port {args.port + 1}") from e
        if e.errno in (errno.EACCES, errno.EPERM):
            raise CliError(f"not allowed to bind {args.host}:{args.port} "
                           "— ports below 1024 need root; pick a higher one.") from e
        raise CliError(f"cannot start the server on {args.host}:{args.port}: "
                       f"{e.strerror or e}") from e
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shorsight",
        description="ShorSight — cryptography inventory & post-quantum readiness (CycloneDX CBOM).",
    )
    parser.add_argument("--version", action=_VersionAction, nargs=0,
                        help="show the version and the knowledge-base revision, then exit")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan", help="scan one or more paths / git URLs / container images / pcap files")
    scan.add_argument("targets", nargs="+",
                      help="local paths, git/GitHub URLs, container images "
                           "(docker://name:tag, oci-archive:/path.tar) or pcap files "
                           "(combined into one inventory)")
    scan.add_argument("-o", "--output", help="write CBOM to this file (default: stdout)")
    from .detectors import DETECTORS
    scan.add_argument("-l", "--language",
                      choices=sorted(set(DETECTORS)
                                     | {"certs", "configs", "keystores", "manual", "installed"}),
                      help="restrict to one artifact kind: a language, or "
                           "'certs'/'configs'/'keystores'/'manual'/'installed' (X.509 / "
                           "TLS-SSH configs / keystores / manual-entry+CBOM-import / "
                           "installed packages of a container image). Default: everything.")
    scan.add_argument("--pretty", action="store_true", default=True,
                      help="pretty-print JSON (default)")
    scan.add_argument("--compact", dest="pretty", action="store_false",
                      help="emit compact JSON")
    scan.add_argument("--assess", action="store_true",
                      help="enable live CVE lookup (online; cached)")
    scan.add_argument("--cve-source", choices=["osv", "nvd"], default="osv",
                      help="CVE backend for --assess: osv (default, PURL-based) or nvd (CPE)")
    scan.add_argument("--refresh-cves", action="store_true",
                      help="ignore the CVE cache (entries otherwise live 24 h; "
                           "SHORSIGHT_CVE_CACHE_HOURS)")
    scan.add_argument("--validate", action="store_true",
                      help="validate the generated CBOM against the CycloneDX 1.7 schema")
    scan.add_argument("--config", metavar="FILE",
                      help="governance.json whose manual overlay (owner, data classification, "
                           "migration status, vendor dependency) is stamped into the CBOM "
                           "(makes the export a complete MV-CBOM record)")
    scan.add_argument("--no-summary", dest="summary", action="store_false",
                      help="suppress the human-readable summary on stderr")
    scan.add_argument("--no-progress", action="store_true",
                      help="suppress the progress bar (it is shown only on a terminal "
                           "anyway; set SHORSIGHT_NO_PROGRESS=1 to disable it permanently)")
    scan.set_defaults(func=cmd_scan, summary=True)

    net = sub.add_parser("netscan",
                         help="actively scan live SSH/TLS endpoints (host:port, CIDR, host, --local)")
    net.add_argument("targets", nargs="*",
                     help="host:port, a CIDR block, or a host/IP (ports discovered via nmap)")
    net.add_argument("--local", action="store_true",
                     help="also scan the local subnet (auto-detected /24 or interface prefix)")
    net.add_argument("-y", "--yes", action="store_true",
                     help="skip the interactive authorization prompt (required non-interactively)")
    net.add_argument("--no-tools", action="store_true",
                     help="use only the built-in probe (ignore ssh-audit/testssl.sh even if present)")
    net.add_argument("--no-nmap", action="store_true",
                     help="skip nmap discovery (only works for explicit host:port targets)")
    net.add_argument("-o", "--output", help="write CBOM to this file (default: stdout)")
    net.add_argument("--pretty", action="store_true", default=True, help="pretty-print JSON (default)")
    net.add_argument("--compact", dest="pretty", action="store_false", help="emit compact JSON")
    net.add_argument("--assess", action="store_true", help="enable live CVE lookup (online; cached)")
    net.add_argument("--cve-source", choices=["osv", "nvd"], default="osv",
                     help="CVE backend for --assess: osv (default) or nvd")
    net.add_argument("--refresh-cves", action="store_true",
                     help="ignore the CVE cache (entries otherwise live 24 h; "
                          "SHORSIGHT_CVE_CACHE_HOURS)")
    net.add_argument("--validate", action="store_true",
                     help="validate the generated CBOM against the CycloneDX 1.7 schema")
    net.add_argument("--config", metavar="FILE",
                     help="governance.json whose manual overlay is stamped into the CBOM")
    net.add_argument("--no-summary", dest="summary", action="store_false",
                     help="suppress the human-readable summary on stderr")
    net.add_argument("--no-progress", action="store_true",
                     help="suppress progress output (shown only on a terminal anyway)")
    net.set_defaults(func=cmd_netscan, summary=True)

    val = sub.add_parser("validate", help="validate a CBOM file against CycloneDX 1.7")
    val.add_argument("file", help="path to a CBOM JSON file")
    val.set_defaults(func=cmd_validate)

    exp = sub.add_parser("export", help="export a CBOM + governance to a multi-sheet .xlsx workbook")
    exp.add_argument("file", help="path to a CBOM JSON file")
    exp.add_argument("-o", "--output", default="shorsight.xlsx", help="output .xlsx file")
    exp.add_argument("--config", help="governance.json to include (default: BSI TR-02102 template)")
    exp.set_defaults(func=cmd_export)

    mrg = sub.add_parser("merge", help="merge several CBOM files into one inventory")
    mrg.add_argument("files", nargs="+", help="CBOM JSON files to combine")
    mrg.add_argument("-o", "--output", help="write merged CBOM here (default: stdout)")
    mrg.set_defaults(func=cmd_merge)

    pol = sub.add_parser("policy", help="manage a governance policy / config")
    polsub = pol.add_subparsers(dest="policy_cmd", required=True)
    pinit = polsub.add_parser("init", help="write a starter governance.json")
    pinit.add_argument("--standard", choices=["tr-02102", "blank"], default="tr-02102",
                       help="policy template to seed (default: BSI TR-02102)")
    pinit.add_argument("-o", "--output", default="governance.json", help="output config file")
    pinit.set_defaults(func=cmd_policy_init)
    pupd = polsub.add_parser("update", help="refresh the embedded BSI TR-02102 policy in a "
                             "governance.json to the bundled revision (keeps everything else)")
    pupd.add_argument("--config", default="governance.json", help="governance.json to update")
    pupd.add_argument("--force", action="store_true",
                      help="also replace a custom (non-TR-02102) policy")
    pupd.set_defaults(func=cmd_policy_update)

    comp = sub.add_parser("compliance", help="check a CBOM against a governance policy")
    comp.add_argument("file", help="path to a CBOM JSON file")
    comp.add_argument("--config", help="governance.json (default: built-in BSI TR-02102 template)")
    comp.add_argument("--sarif", metavar="FILE", help="also write violations as SARIF 2.1.0 (CI code scanning)")
    comp.set_defaults(func=cmd_compliance)

    rsk = sub.add_parser("risk", help="Mosca-based risk analysis of a CBOM "
                                      "(add --interview to fill in the inputs)")
    rsk.add_argument("file", help="path to a CBOM JSON file")
    rsk.add_argument("--config", help="governance.json (Mosca params, asset shelf-lives, unknowns)")
    rsk.add_argument("--interview", action="store_true",
                     help="guided questionnaire for the manual risk inputs (ownership, "
                          "shelf-life X, migration time Y, security objectives, economic "
                          "damage, migration status and the treatment per risk object); "
                          "writes the answers into --config")
    rsk.add_argument("--only", choices=[*INTERVIEW_SECTIONS, "all"], default="all",
                     help="with --interview: run only one section (default: all)")
    rsk.add_argument("--write-cbom", metavar="FILE",
                     help="with --interview: also write a CBOM with the answers stamped in")
    rsk.set_defaults(func=cmd_risk)

    dif = sub.add_parser("diff", help="compare two CBOMs: what is new, what is gone, what got worse")
    dif.add_argument("old", help="the earlier CBOM JSON file")
    dif.add_argument("new", help="the later CBOM JSON file")
    dif.add_argument("--config", help="governance.json to rate both with")
    dif.add_argument("--json", action="store_true", help="print the comparison as JSON")
    dif.add_argument("--fail-on-new", action="store_true",
                     help="exit with 1 if broken or quantum-vulnerable cryptography or a "
                          "library CVE was added (for CI)")
    dif.set_defaults(func=cmd_diff)

    cam = sub.add_parser("camm", help="CAMM crypto-agility maturity assessment "
                                      "(add --interview to answer the questionnaire)")
    cam.add_argument("file", help="path to a CBOM JSON file")
    cam.add_argument("--config", help="governance.json (manual CAMM answers)")
    cam.add_argument("--interview", action="store_true",
                     help="walk the 25-requirement CAMM questionnaire one question at a "
                          "time; writes the answers into --config")
    cam.add_argument("--all", action="store_true",
                     help="with --interview: also ask the requirements the tool can "
                          "evidence from the inventory (skipped by default)")
    cam.add_argument("--write-cbom", metavar="FILE",
                     help="with --interview: also write a CBOM with the answers stamped in")
    cam.set_defaults(func=cmd_camm)

    enr = sub.add_parser("enrich", help="stamp the governance.json overlay into a CBOM")
    enr.add_argument("file", help="path to a CBOM JSON file")
    enr.add_argument("--config", help="governance.json (default: built-in BSI TR-02102 template)")
    enr.add_argument("-o", "--output", help="write the enriched CBOM here (default: stdout)")
    enr.set_defaults(func=cmd_enrich)

    gov = sub.add_parser("govern", help="run all governance analyses (compliance + risk + CAMM)")
    gov.add_argument("file", help="path to a CBOM JSON file")
    gov.add_argument("--config", help="governance.json (default: built-in BSI TR-02102 template)")
    gov.add_argument("-o", "--output", help="write the full governance result as JSON")
    gov.set_defaults(func=cmd_govern)

    srv = sub.add_parser("serve", help="launch the interactive Crypto Inventory web app")
    srv.add_argument("--host", default="127.0.0.1", help="bind host (default: localhost)")
    srv.add_argument("--port", type=int, default=8000, help="port (default: 8000)")
    srv.add_argument("--no-browser", action="store_true", help="do not open a browser")
    srv.set_defaults(func=cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except CliError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\naborted.", file=sys.stderr)
        return 130
    except BrokenPipeError:
        # `shorsight scan … | head` closes the pipe early; that is not a failure.
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
