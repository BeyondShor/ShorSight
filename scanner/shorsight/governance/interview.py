"""Guided terminal interviews that fill in the manual half of the governance record.

Risk and maturity both need judgements a scanner cannot make: how long data must stay
secret, who owns the risk, what a failure would cost, how far a migration has come, and
the 25 CAMM answers. Until now those could only be entered in the web UI, which makes a
console-only or automated workflow impossible.

Two interviews live here, both driven by the same small prompter:

* :func:`risk_interview`  — global Mosca parameters, then per source, per crypto asset, and
  finally the risk treatment for each *(asset × algorithm)* tuple the matrices contain.
* :func:`camm_interview`  — the CAMM questionnaire, one requirement at a time.

Both read the current `governance.json` as their defaults and write the answers back into
it, so a run is resumable: answering nothing changes nothing, and a second run starts from
where the first left off. Nothing here reads `stdin` directly — the prompter takes an
`ask` callable, which is what makes the whole thing testable without a terminal.
"""
from __future__ import annotations

import sys

from .config import SECURITY_OBJECTIVES, treatment_key

# The MV-CBOM migration status vocabulary, mirroring the web UI's dropdown.
MIGRATION_STATUS = ["not-started", "planned", "in-progress", "hybrid", "pqc-only",
                    "not-applicable"]
CRITICALITY = ["high", "medium", "low", "unknown"]
CAMM_STATUS = ["met", "partial", "no"]
SECTIONS = ["global", "assets", "components", "treatments"]

_OBJECTIVE_HELP = {
    "confidentiality": "Damage if the protected data became readable by the wrong party.",
    "integrity": "Damage if the data could be altered without detection.",
    "authenticity": "Damage if an attacker could impersonate this system or its users.",
    "nonRepudiation": "Damage if a party could plausibly deny an action they took.",
}
_LEVEL_HELP = ("1 = negligible · 2 = limited/manageable · 3 = considerable · "
               "4 = existence-threatening")


class Abort(Exception):
    """The operator asked to stop (Ctrl-C, EOF, or 'q'). Answers so far are kept."""


class Prompter:
    """Ask questions on a terminal, with defaults, help text and a quit key.

    Every question accepts an empty answer, which keeps the current value — so walking
    through an interview and pressing Enter throughout is a no-op. ``?`` prints the help
    for the question, ``q`` aborts the run.
    """

    def __init__(self, ask=None, out=None, auto_default: bool = False):
        self._ask = ask or input
        self.out = out or sys.stderr
        # auto_default answers every question with its default: used to check a
        # non-interactive invocation writes exactly what it started with.
        self.auto_default = auto_default
        self.answered = 0
        # whether the *last* question was actually answered, as opposed to accepting the
        # offered default. Callers use it to avoid writing a default back as a decision.
        self.touched = False

    # -- output ------------------------------------------------------------------

    def say(self, text: str = "") -> None:
        print(text, file=self.out)

    def section(self, title: str, subtitle: str = "") -> None:
        self.say()
        self.say("═" * 72)
        self.say(f"  {title}")
        if subtitle:
            self.say(f"  {subtitle}")
        self.say("═" * 72)

    def item(self, title: str, subtitle: str = "") -> None:
        self.say()
        self.say(f"── {title}")
        if subtitle:
            self.say(f"   {subtitle}")

    # -- input -------------------------------------------------------------------

    def _raw(self, prompt: str, help_text: str) -> str:
        while True:
            if self.auto_default:
                return ""
            self.out.write(prompt)
            self.out.flush()
            try:
                answer = self._ask("")
            except (EOFError, KeyboardInterrupt):
                self.say()
                raise Abort() from None
            answer = (answer or "").strip()
            if answer == "?":
                self.say(f"   {help_text or 'No further help for this question.'}")
                continue
            if answer.lower() == "q":
                raise Abort()
            return answer

    def text(self, question: str, default: str = "", help_text: str = "") -> str:
        shown = f" [{default}]" if default else " [empty]"
        got = self._raw(f"   {question}{shown}: ", help_text)
        self.touched = bool(got)
        if got:
            self.answered += 1
        # '-' explicitly clears a value that currently has one
        return "" if got == "-" else (got or default)

    def choice(self, question: str, options: list, default: str = "",
               help_text: str = "") -> str:
        opts = "/".join(f"[{o}]" if o == default else o for o in options)
        while True:
            got = self._raw(f"   {question} ({opts}): ", help_text)
            if not got:
                self.touched = False
                return default
            matches = [o for o in options if o.lower().startswith(got.lower())]
            if len(matches) == 1:
                self.touched = True
                self.answered += 1
                return matches[0]
            self.say(f"   ! pick one of: {', '.join(options)}")

    def integer(self, question: str, default=None, lo=None, hi=None,
                help_text: str = ""):
        shown = f" [{default}]" if default is not None else " [unset]"
        while True:
            got = self._raw(f"   {question}{shown}: ", help_text)
            if not got:
                self.touched = False
                return default
            if got == "-":
                self.touched = True
                return None
            try:
                value = int(got)
            except ValueError:
                self.say("   ! enter a whole number")
                continue
            if (lo is not None and value < lo) or (hi is not None and value > hi):
                self.say(f"   ! must be between {lo} and {hi}")
                continue
            self.touched = True
            self.answered += 1
            return value

    def yesno(self, question: str, default: bool = False, help_text: str = "") -> bool:
        got = self.choice(question, ["yes", "no"], "yes" if default else "no", help_text)
        return got == "yes"

    def confirm_section(self, name: str, count: int, unit: str) -> bool:
        """Offer to skip a whole section before it starts."""
        got = self.choice(f"{name}: {count} {unit} to review — continue or skip?",
                          ["continue", "skip"], "continue",
                          "Skipping leaves every value in this section untouched.")
        return got == "continue"


# --------------------------------------------------------------------------- #
# risk
# --------------------------------------------------------------------------- #
def _record(entry: dict, key: str, value, p: Prompter) -> None:
    """Write `value` only if the operator actually gave it, or the key was already set.

    Accepting an offered default must not turn it into a stored decision: a written
    `shelfLifeYears` silently pins that asset against later changes to the global default,
    and a written treatment of "avoid" would fabricate a risk decision nobody made."""
    if p.touched or key in entry:
        if value in (None, ""):
            entry.pop(key, None)
        else:
            entry[key] = value


def _asset_entry(config, label: str) -> dict:
    return config.data.setdefault("assets", {}).setdefault(label, {})


def _prune(config) -> None:
    """Drop entries an aborted run left behind empty.

    Each section creates its entry before asking, so quitting at the first question of an
    item would otherwise leave a `{}` in the config. Partial answers are kept — only
    entries with nothing in them at all go."""
    for section in ("assets", "components", "treatments"):
        store = config.data.get(section) or {}
        for key in [k for k, v in store.items() if not v]:
            del store[key]


def _global_section(p: Prompter, config) -> None:
    r = config.risk
    p.section("1 · Global parameters",
              "The organisation-wide horizons every Mosca calculation is measured against.")
    r["crqcYear"] = p.integer(
        "Year a cryptographically relevant quantum computer is assumed (Z)",
        r.get("crqcYear", 2035), 2024, 2100,
        "Mosca's Z for confidentiality. BSI TR-02102 currently assumes ~2035.")
    r["crqcYearSignatures"] = p.integer(
        "…and for signatures (Z for signatures)",
        r.get("crqcYearSignatures", 2030), 2024, 2100,
        "Signatures cannot be forged retroactively, so the earliest credible CRQC is the "
        "prudent horizon — Cloudflare reads Google's 2029 migration target as Q-Day possibly by 2030.")
    r["migrationYears"] = p.integer(
        "Default time a migration takes, in years (Y)", r.get("migrationYears", 3), 0, 50,
        "Mosca's Y: how long it takes you to replace an algorithm once you start. "
        "Can be overridden per source in the next section.")
    r["defaultShelfLifeYears"] = p.integer(
        "Default data shelf-life, in years (X)", r.get("defaultShelfLifeYears", 10), 0, 100,
        "Mosca's X: how long the protected data must stay secret. Also per-source "
        "overridable below.")


def _assets_section(p: Prompter, config, labels: list) -> None:
    p.section("2 · Sources", "Ownership and impact, per scanned source. These drive the "
                             "shared impact axis of both risk matrices.")
    if not labels:
        p.say("   (no sources in this CBOM — nothing to do)")
        return
    if not p.confirm_section("Sources", len(labels), "source(s)"):
        return
    for i, label in enumerate(labels, 1):
        a = _asset_entry(config, label)
        p.item(f"[{i}/{len(labels)}] {label}")
        _record(a, "owner", p.text("Asset owner", a.get("owner", ""),
                                   "Who runs this system (RACI 'responsible')."), p)
        _record(a, "riskOwner",
                p.text("Risk owner", a.get("riskOwner", ""),
                       "Who is accountable for accepting or funding the risk decision. "
                       "Defaults the 'decided by' field later."), p)
        _record(a, "dataClassification",
                p.text("Data classification", a.get("dataClassification", ""),
                       "Your own scheme, e.g. public / internal / confidential / secret."), p)
        _record(a, "criticality",
                p.choice("Business criticality", CRITICALITY,
                         a.get("criticality", "unknown"),
                         "Only a fallback: used for a provisional impact until the "
                         "objectives below are all set."), p)
        _record(a, "shelfLifeYears",
                p.integer("Shelf-life X, in years",
                          a.get("shelfLifeYears", config.risk["defaultShelfLifeYears"]),
                          0, 100,
                          "How long this source's data must stay secret. '-' falls back "
                          "to the global default."), p)
        _record(a, "migrationYears",
                p.integer("Migration time Y, in years",
                          a.get("migrationYears", config.risk["migrationYears"]), 0, 50,
                          "How long replacing an algorithm takes here. '-' falls back to "
                          "the global default."), p)

        p.say(f"   Security objectives (1–4). {_LEVEL_HELP}")
        objectives = dict(a.get("securityObjectives") or {})
        for key in SECURITY_OBJECTIVES:
            _record(objectives, key,
                    p.integer(f"  {key}", objectives.get(key), 1, 4, _OBJECTIVE_HELP[key]), p)
        if objectives:
            a["securityObjectives"] = objectives
        _record(a, "economicDamage",
                p.integer("Economic damage if this fails (1–4)", a.get("economicDamage"),
                          1, 4,
                          "The business/financial loss, independent of the objectives "
                          "above. The tuple's impact is max(relevant objectives, this). "
                          f"{_LEVEL_HELP}"), p)


def _components_section(p: Prompter, config, components: list) -> None:
    p.section("3 · Crypto assets", "Where each algorithm stands in your migration.")
    if not components:
        p.say("   (no crypto assets in this CBOM — nothing to do)")
        return
    if not p.confirm_section("Crypto assets", len(components), "algorithm(s)"):
        return
    store = config.data.setdefault("components", {})
    for i, name in enumerate(components, 1):
        c = store.setdefault(name, {})
        p.item(f"[{i}/{len(components)}] {name}")
        _record(c, "migrationStatus",
                p.choice("Migration status", MIGRATION_STATUS,
                         c.get("migrationStatus", "not-started"),
                         "How far this algorithm's replacement has come. "
                         "'not-applicable' if it needs no migration (already quantum-safe, "
                         "or not used in anger)."), p)
        _record(c, "vendorDependency",
                p.yesno("Does replacing it depend on a vendor?",
                        bool(c.get("vendorDependency", False)),
                        "Yes if you cannot change it yourself — it ships inside a product, "
                        "an appliance or a service you buy."), p)


def _treatments_section(p: Prompter, config, cbom) -> None:
    """Per (asset × algorithm) risk treatment, over the tuples the matrices actually hold."""
    from . import risk as risk_engine

    p.section("4 · Risk treatment",
              "One decision per (source × algorithm) risk object, as BSI 200-3 requires.")
    result = risk_engine.analyze(cbom, config)
    # the matrices hold their tuples per cell; flatten them, worst risk first so a
    # half-finished run has still covered what matters
    tuples = [t for bucket in ("acute", "quantum")
              for cell in result["riskMatrix"][bucket]["cells"]
              for t in cell["tuples"]]
    tuples.sort(key=lambda t: (-t["categoryRank"], -t["impactLevel"], -t["urgency"],
                               t["asset"], t["component"]))
    if not tuples:
        p.say("   (no acute or quantum risk objects — nothing to treat)")
        return
    if not p.confirm_section("Risk treatment", len(tuples), "risk object(s)"):
        return
    store = config.data.setdefault("treatments", {})
    for i, t in enumerate(tuples, 1):
        key = treatment_key(t["asset"], t["component"])
        entry = store.setdefault(key, {})
        state = "" if t["impactState"] == "confirmed" else " (provisional)"
        p.item(f"[{i}/{len(tuples)}] {t['component']} on {t['asset']}",
               f"{t['category'].upper()} risk · impact {t['impactLevel']}{state} · "
               f"urgency {t['urgency']}")
        allowed = t["allowedTreatments"]
        if len(allowed) < 4:
            p.say("   Impact is 4 (existence-threatening): transfer and accept are barred "
                  "by policy.")
        # A treatment is a decision on the record: it is stored only when the operator
        # actually picks one. Accepting the offered default would otherwise write, say,
        # "avoid" for a tuple nobody ever looked at.
        _record(entry, "option",
                p.choice("Treatment", allowed, entry.get("option") or allowed[0],
                         "avoid = stop using it · reduce = mitigate/replace · "
                         "transfer = insure or contract it away · accept = live with it, "
                         "documented."), p)
        _record(entry, "note",
                p.text("Justification", entry.get("note", ""),
                       "Why this option. An accepted risk without a reason is not an "
                       "accepted risk."), p)
        _record(entry, "decidedBy",
                p.text("Decided by", entry.get("decidedBy") or t["decidedBy"],
                       "The person accountable for this decision."), p)


def risk_interview(cbom: dict, config, prompter: Prompter | None = None,
                   only: str = "all") -> dict:
    """Walk the operator through the manual risk inputs, writing into `config`.

    `only` restricts the run to one section (see :data:`SECTIONS`). Returns a small report
    of what ran; the caller saves the config."""
    from . import inventory

    p = prompter or Prompter()
    sections = SECTIONS if only in ("all", "") else [only]
    labels = [s["label"] for s in inventory.sources(cbom)]
    components = sorted({a["canonical"] for a in inventory.crypto_assets(cbom)})

    p.say()
    p.say("Risk interview — Enter keeps the current value, '?' explains a question, "
          "'-' clears one, 'q' stops.")
    aborted = False
    try:
        if "global" in sections:
            _global_section(p, config)
        if "assets" in sections:
            _assets_section(p, config, labels)
        if "components" in sections:
            _components_section(p, config, components)
        if "treatments" in sections:
            # after the asset section, so impact (and therefore the allowed treatments
            # at impact 4) is computed from what was just entered
            _treatments_section(p, config, cbom)
    except Abort:
        aborted = True
        p.say()
        p.say("stopped — everything answered so far is kept.")
    _prune(config)
    return {"sections": sections, "answered": p.answered, "aborted": aborted,
            "sources": len(labels), "components": len(components)}


# --------------------------------------------------------------------------- #
# CAMM
# --------------------------------------------------------------------------- #
def camm_interview(cbom: dict, config, prompter: Prompter | None = None,
                   include_auto: bool = False) -> dict:
    """Walk the CAMM questionnaire, one requirement at a time, writing into `config`.

    Requirements the tool can evidence from the inventory are shown with their derived
    answer and skipped by default — `include_auto` asks them anyway."""
    from . import camm as camm_engine

    p = prompter or Prompter()
    result = camm_engine.evaluate(cbom, config)
    reqs = sorted(result["requirements"], key=lambda r: (r["level"], r["id"]))
    asked = [r for r in reqs if include_auto or not r["auto"]]

    p.say()
    p.say("CAMM questionnaire — Enter keeps the current answer, '?' shows the acceptance "
          "criterion, 'q' stops.")
    p.say(f"Currently Level {result['level']} ({result['levelName']}) — "
          f"{result['metCount']}/{result['total']} requirements met.")
    if not include_auto:
        auto = sum(1 for r in reqs if r["auto"])
        if auto:
            p.say(f"{auto} requirement(s) are evidenced from the inventory and are skipped; "
                  f"use --all to answer them by hand anyway.")

    store = config.data.setdefault("camm", {})
    names = camm_engine.level_names()
    aborted = False
    level = None
    try:
        for i, r in enumerate(asked, 1):
            if r["level"] != level:
                level = r["level"]
                p.section(f"Level {level} — {names.get(level, '')}".rstrip(" —"),
                          f"{sum(1 for x in asked if x['level'] == level)} requirement(s) "
                          "to answer at this level")
            current = store.get(r["id"], {}) or {}
            p.item(f"[{i}/{len(asked)}] {r['id']} {r['name']}  ({r['category']})",
                   r["description"])
            if r["auto"]:
                p.say(f"   tool's evidence: {r['status']}")
            entry = dict(current)
            _record(entry, "status",
                    p.choice("Status", CAMM_STATUS, current.get("status") or r["status"],
                             r.get("acceptance") or r["description"]), p)
            _record(entry, "note",
                    p.text("Note", current.get("note", ""),
                           "Evidence, a ticket, or why it is only partial. Optional."), p)
            if entry:
                store[r["id"]] = entry
    except Abort:
        aborted = True
        p.say()
        p.say("stopped — everything answered so far is kept.")

    _prune(config)
    after = camm_engine.evaluate(cbom, config)
    return {"answered": p.answered, "aborted": aborted, "asked": len(asked),
            "levelBefore": result["level"], "levelAfter": after["level"],
            "levelNameAfter": after["levelName"],
            "metBefore": result["metCount"], "metAfter": after["metCount"],
            "total": after["total"]}
