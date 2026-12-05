"""The guided terminal interviews for risk and CAMM.

They exist so the manual half of the governance record — the judgements a scanner cannot
make — can be filled in from the console instead of only in the web UI. Every test drives
the real interview with a scripted `ask`, so what is exercised is what an operator types."""
import json

import pytest
from shorsight.cbom.validate import validate_cbom
from shorsight.governance import default_config, enrich_cbom, run
from shorsight.governance.camm import evaluate as camm_evaluate
from shorsight.governance.config import treatment_key
from shorsight.governance.interview import (
    CAMM_STATUS,
    MIGRATION_STATUS,
    SECTIONS,
    Abort,
    Prompter,
    camm_interview,
    risk_interview,
)


class Script:
    """A scripted operator: hands back the next answer each time it is asked."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.asked = 0

    def __call__(self, _prompt=""):
        self.asked += 1
        if not self.answers:
            return ""            # ran out: keep every remaining default
        return self.answers.pop(0)


def _prompter(*answers, out=None):
    import io
    return Prompter(ask=Script(*answers), out=out or io.StringIO())


@pytest.fixture
def cbom():
    """A small CBOM with one source and a mix of broken / quantum-unsafe algorithms."""
    from shorsight.cbom import build_cbom
    from shorsight.detectors import PythonDetector
    from shorsight.knowledge.base import default_knowledge_base

    kb = default_knowledge_base()
    src = ("import hashlib\n"
           "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
           "hashlib.md5(b'x')\n"
           "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
           "ec.generate_private_key(ec.SECP384R1())\n")
    findings = PythonDetector(kb).scan("app.py", src)
    for f in findings:
        f.location.source, f.location.source_kind = "svc", "local"
    return build_cbom(findings, "svc", tool_version="test",
                      sources=[{"label": "svc", "kind": "local"}])


# --------------------------------------------------------------------------- #
# the prompter
# --------------------------------------------------------------------------- #
def test_empty_answer_keeps_the_default():
    p = _prompter("", "", "")
    assert p.text("name", "old") == "old"
    assert p.integer("count", 7) == 7
    assert p.choice("pick", ["a", "b"], "b") == "b"


def test_a_dash_clears_a_value():
    p = _prompter("-", "-")
    assert p.text("name", "old") == ""
    assert p.integer("count", 7) is None


def test_a_choice_can_be_abbreviated():
    assert _prompter("re").choice("t", ["avoid", "reduce"], "avoid") == "reduce"


def test_an_ambiguous_choice_is_re_asked():
    """'a' matches nothing uniquely here, so it must ask again rather than guess."""
    p = _prompter("x", "avoid")
    assert p.choice("t", ["avoid", "reduce"], "reduce") == "avoid"


def test_an_out_of_range_number_is_re_asked():
    p = _prompter("9", "3")
    assert p.integer("level", None, 1, 4) == 3


def test_a_non_number_is_re_asked():
    p = _prompter("soon", "5")
    assert p.integer("years", None, 0, 50) == 5


def test_question_mark_shows_help_then_re_asks():
    import io
    out = io.StringIO()
    p = _prompter("?", "yes", out=out)
    assert p.yesno("ready", False, help_text="It explains itself.") is True
    assert "It explains itself." in out.getvalue()


def test_q_aborts():
    with pytest.raises(Abort):
        _prompter("q").text("name", "")


def test_eof_aborts():
    def eof(_=""):
        raise EOFError

    import io
    with pytest.raises(Abort):
        Prompter(ask=eof, out=io.StringIO()).text("name", "")


def test_answered_counts_only_real_answers():
    p = _prompter("Jane", "", "4")
    p.text("owner", "")
    p.text("class", "keep")
    p.integer("level", None, 1, 4)
    assert p.answered == 2


# --------------------------------------------------------------------------- #
# risk interview
# --------------------------------------------------------------------------- #
def test_risk_interview_records_every_asset_field(cbom):
    cfg = default_config("tr-02102")
    answers = ["", "", "", "",                      # global: keep the defaults
               "continue",                          # sources
               "Platform", "Jane", "confidential", "high", "12", "2",
               "4", "3", "3", "2", "4",             # objectives + economic damage
               "skip",                              # components
               "skip"]                              # treatments
    report = risk_interview(cbom, cfg, prompter=_prompter(*answers))
    a = cfg.asset("svc")
    assert a["owner"] == "Platform" and a["riskOwner"] == "Jane"
    assert a["dataClassification"] == "confidential" and a["criticality"] == "high"
    assert a["shelfLifeYears"] == 12 and a["migrationYears"] == 2
    assert a["securityObjectives"] == {"confidentiality": 4, "integrity": 3,
                                       "authenticity": 3, "nonRepudiation": 2}
    assert a["economicDamage"] == 4
    assert report["aborted"] is False


def test_the_interview_turns_a_provisional_impact_into_a_confirmed_one(cbom):
    """The point of the asset section: the risk matrices stop guessing the impact."""
    cfg = default_config("tr-02102")

    def states(c):
        r = run(cbom, c).risk
        return {t["impactState"]
                for b in ("acute", "quantum")
                for cell in r["riskMatrix"][b]["cells"] for t in cell["tuples"]}

    assert states(cfg) == {"provisional"}
    risk_interview(cbom, cfg, prompter=_prompter(
        "", "", "", "", "continue", "", "", "", "high", "", "",
        "4", "4", "4", "4", "4", "skip", "skip"))
    assert states(cfg) == {"confirmed"}


def test_answering_nothing_changes_nothing(cbom):
    """Walking the whole interview pressing Enter must be a no-op."""
    cfg = default_config("tr-02102")
    before = json.dumps(cfg.to_dict(), sort_keys=True)
    risk_interview(cbom, cfg, prompter=Prompter(ask=Script(), out=None,
                                                auto_default=True))
    assert json.dumps(cfg.to_dict(), sort_keys=True) == before


def test_a_section_can_be_skipped(cbom):
    cfg = default_config("tr-02102")
    risk_interview(cbom, cfg, prompter=_prompter("", "", "", "", "skip", "skip", "skip"))
    assert cfg.assets == {}, "the skipped section still wrote something"


@pytest.mark.parametrize("section", SECTIONS)
def test_only_runs_one_section(section, cbom):
    """--only must touch its section and leave the others alone."""
    cfg = default_config("tr-02102")
    cfg.risk["crqcYear"] = 2035
    risk_interview(cbom, cfg, prompter=_prompter("2040"), only=section)
    if section == "global":
        assert cfg.risk["crqcYear"] == 2040
    else:
        assert cfg.risk["crqcYear"] == 2035


def test_global_section_records_both_crqc_horizons(cbom):
    cfg = default_config("tr-02102")
    risk_interview(cbom, cfg, prompter=_prompter("2040", "2032", "5", "15"),
                   only="global")
    assert cfg.risk["crqcYear"] == 2040
    assert cfg.risk["crqcYearSignatures"] == 2032
    assert cfg.risk["migrationYears"] == 5
    assert cfg.risk["defaultShelfLifeYears"] == 15


def test_components_section_records_migration_status(cbom):
    cfg = default_config("tr-02102")
    # continue, then for every component: status + vendor answer
    answers = ["continue"] + ["planned", "yes"] * 20
    risk_interview(cbom, cfg, prompter=_prompter(*answers), only="components")
    assert cfg.components, "no component was recorded"
    for c in cfg.components.values():
        assert c["migrationStatus"] == "planned"
        assert c["vendorDependency"] is True


def test_treatments_are_recorded_per_tuple(cbom):
    cfg = default_config("tr-02102")
    answers = ["continue"] + ["reduce", "scheduled for Q3", "Jane"] * 40
    risk_interview(cbom, cfg, prompter=_prompter(*answers), only="treatments")
    assert cfg.treatments, "no treatment was recorded"
    for t in cfg.treatments.values():
        assert t["option"] == "reduce"
        assert t["note"] == "scheduled for Q3"
        assert t["decidedBy"] == "Jane"


def test_the_impact_4_guardrail_reaches_the_interview(cbom):
    """At impact 4 the engine bars transfer/accept — the interview must not offer them."""
    cfg = default_config("tr-02102")
    # set every objective and the economic damage to 4 => impact 4
    risk_interview(cbom, cfg, prompter=_prompter(
        "", "", "", "", "continue", "", "", "", "", "", "",
        "4", "4", "4", "4", "4", "skip", "skip"))

    import io
    out = io.StringIO()
    # try to pick 'accept'; it is not on offer, so the prompt repeats and the default wins
    risk_interview(cbom, cfg, prompter=_prompter("continue", "accept", "", "", out=out),
                   only="treatments")
    shown = out.getvalue()
    assert "transfer and accept are barred" in shown
    assert all(t["option"] in ("avoid", "reduce") for t in cfg.treatments.values())


def test_treatment_decided_by_defaults_to_the_risk_owner(cbom):
    """Accepting the offered decider stores nothing — the engine and the exported CBOM
    both resolve it from the source's risk owner, so the record is not lost."""
    cfg = default_config("tr-02102")
    risk_interview(cbom, cfg, prompter=_prompter(
        "", "", "", "", "continue", "", "Jane Risk", "", "", "", "",
        "", "", "", "", "", "skip", "skip"))
    risk_interview(cbom, cfg, prompter=_prompter(*(["continue"] + ["reduce", "", ""] * 40)),
                   only="treatments")
    assert cfg.treatments

    r = run(cbom, cfg).risk
    tuples = [t for b in ("acute", "quantum")
              for cell in r["riskMatrix"][b]["cells"] for t in cell["tuples"]]
    assert tuples and all(t["decidedBy"] == "Jane Risk" for t in tuples)

    doc = enrich_cbom(cbom, cfg)
    stamped = [json.loads(p["value"]) for c in doc["components"]
               for p in c.get("properties", []) if p["name"] == "crypto:riskTreatment"]
    assert stamped and all(t["decidedBy"] == "Jane Risk" for t in stamped)


def test_quitting_keeps_what_was_answered_and_leaves_no_empty_entries(cbom):
    cfg = default_config("tr-02102")
    report = risk_interview(cbom, cfg, prompter=_prompter(
        "", "", "", "", "continue", "Platform", "q"))
    assert report["aborted"] is True
    assert cfg.asset("svc")["owner"] == "Platform"
    # the abort must not leave `{}` placeholders behind
    assert all(v for v in cfg.assets.values())
    assert all(v for v in cfg.components.values())
    assert all(v for v in cfg.treatments.values())


def test_a_resumed_run_offers_the_previous_answers(cbom):
    """The second run's defaults are the first run's answers, so Enter keeps them."""
    cfg = default_config("tr-02102")
    risk_interview(cbom, cfg, prompter=_prompter(
        "", "", "", "", "continue", "Platform", "Jane", "secret", "high", "12", "2",
        "4", "3", "3", "2", "4", "skip", "skip"))
    first = json.dumps(cfg.assets, sort_keys=True)
    # walk it again answering nothing at all
    risk_interview(cbom, cfg, prompter=Prompter(ask=Script(), auto_default=True))
    assert json.dumps(cfg.assets, sort_keys=True) == first


# --------------------------------------------------------------------------- #
# CAMM interview
# --------------------------------------------------------------------------- #
def test_camm_interview_records_answers_and_notes(cbom):
    cfg = default_config("tr-02102")
    report = camm_interview(cbom, cfg, prompter=_prompter("met", "we have a CMDB"))
    assert cfg.camm, "nothing was recorded"
    first = next(iter(cfg.camm.values()))
    assert first["status"] == "met" and first["note"] == "we have a CMDB"
    assert report["aborted"] is False


def test_camm_skips_tool_evidenced_requirements_by_default(cbom):
    cfg = default_config("tr-02102")
    result = camm_evaluate(cbom, cfg)
    auto = {r["id"] for r in result["requirements"] if r["auto"]}
    assert auto, "the fixture evidences nothing automatically — test is meaningless"
    report = camm_interview(cbom, cfg, prompter=Prompter(ask=Script(), auto_default=True))
    assert report["asked"] == result["total"] - len(auto)
    assert not (auto & set(cfg.camm)), "an auto-evidenced requirement was asked anyway"


def test_camm_all_asks_the_auto_evidenced_ones_too(cbom):
    cfg = default_config("tr-02102")
    total = camm_evaluate(cbom, cfg)["total"]
    report = camm_interview(cbom, cfg, include_auto=True,
                            prompter=Prompter(ask=Script(), auto_default=True))
    assert report["asked"] == total


def test_answering_every_requirement_met_reaches_level_4(cbom):
    cfg = default_config("tr-02102")
    report = camm_interview(cbom, cfg, include_auto=True,
                            prompter=_prompter(*(["met", ""] * 30)))
    assert report["levelAfter"] == 4
    assert report["metAfter"] == report["total"]


def test_camm_level_stays_staged(cbom):
    """One unmet requirement at level 1 keeps the whole assessment at level 0."""
    cfg = default_config("tr-02102")
    camm_interview(cbom, cfg, include_auto=True, prompter=_prompter(*(["met", ""] * 30)))
    first_l1 = min(r["id"] for r in camm_evaluate(cbom, cfg)["requirements"]
                    if r["level"] == 1)
    cfg.camm[first_l1] = {"status": "no"}
    assert camm_evaluate(cbom, cfg)["level"] == 0


def test_camm_quitting_keeps_earlier_answers(cbom):
    cfg = default_config("tr-02102")
    report = camm_interview(cbom, cfg, prompter=_prompter("met", "", "q"))
    assert report["aborted"] is True
    assert len(cfg.camm) == 1


@pytest.mark.parametrize("status", CAMM_STATUS)
def test_every_camm_status_is_accepted(status, cbom):
    cfg = default_config("tr-02102")
    camm_interview(cbom, cfg, prompter=_prompter(status, ""))
    assert next(iter(cfg.camm.values()))["status"] == status


@pytest.mark.parametrize("status", MIGRATION_STATUS)
def test_every_migration_status_is_accepted(status, cbom):
    cfg = default_config("tr-02102")
    risk_interview(cbom, cfg, prompter=_prompter(*(["continue"] + [status, "no"] * 40)),
                   only="components")
    assert all(c["migrationStatus"] == status for c in cfg.components.values())


# --------------------------------------------------------------------------- #
# the answers reach the CBOM
# --------------------------------------------------------------------------- #
def _fully_answered(cbom):
    cfg = default_config("tr-02102")
    risk_interview(cbom, cfg, prompter=_prompter(
        "2040", "2032", "4", "11",
        "continue", "Platform", "Jane", "confidential", "high", "12", "2",
        "4", "3", "3", "2", "4",
        *(["continue"] + ["planned", "yes"] * 40),
        *(["continue"] + ["reduce", "Q3 migration", "Jane"] * 60)))
    camm_interview(cbom, cfg, include_auto=True, prompter=_prompter(*(["met", ""] * 30)))
    return cfg


def test_enriched_cbom_carries_the_whole_manual_record(cbom):
    cfg = _fully_answered(cbom)
    doc = enrich_cbom(cbom, cfg)

    meta = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
    gov = json.loads(next(p["value"] for p in doc["metadata"]["properties"]
                      if p["name"] == "crypto:sourceGovernance"))
    assert gov["owner"] == "Platform" and gov["riskOwner"] == "Jane"
    assert gov["shelfLifeYears"] == 12 and gov["migrationYears"] == 2
    assert gov["economicDamage"] == 4
    assert gov["securityObjectives"]["confidentiality"] == 4

    params = json.loads(meta["crypto:riskParameters"])
    assert params["crqcYear"] == 2040 and params["crqcYearSignatures"] == 2032

    camm = json.loads(meta["crypto:cammAssessment"])
    assert camm["level"] == 4 and len(camm["answers"]) == 25

    props = [p for c in doc["components"] for p in c.get("properties", [])]
    treatments = [json.loads(p["value"]) for p in props if p["name"] == "crypto:riskTreatment"]
    assert treatments, "no risk treatment reached the CBOM"
    assert all(t["option"] == "reduce" and t["decidedBy"] == "Jane" for t in treatments)
    assert any(p["name"] == "crypto:migrationStatus" and p["value"] == "planned" for p in props)


def test_the_enriched_cbom_stays_schema_valid(cbom):
    doc = enrich_cbom(cbom, _fully_answered(cbom))
    assert validate_cbom(doc) == []


def test_enrichment_is_idempotent(cbom):
    cfg = _fully_answered(cbom)
    once = enrich_cbom(cbom, cfg)
    assert enrich_cbom(once, cfg) == once


def test_enriching_a_changed_config_updates_rather_than_duplicates(cbom):
    """The singleton metadata entries must be replaced on a second pass, not appended."""
    cfg = _fully_answered(cbom)
    once = enrich_cbom(cbom, cfg)
    cfg.risk["crqcYear"] = 2029
    twice = enrich_cbom(once, cfg)
    params = [p for p in twice["metadata"]["properties"] if p["name"] == "crypto:riskParameters"]
    assert len(params) == 1
    assert json.loads(params[0]["value"])["crqcYear"] == 2029


def test_treatment_key_matches_what_the_engine_looks_up(cbom):
    """The interview must store treatments under the key risk.py reads them back with."""
    cfg = _fully_answered(cbom)
    r = run(cbom, cfg).risk
    tuples = [t for b in ("acute", "quantum")
              for cell in r["riskMatrix"][b]["cells"] for t in cell["tuples"]]
    assert tuples
    for t in tuples:
        assert treatment_key(t["asset"], t["component"]) in cfg.treatments
        assert t["treatment"] == "reduce", "the stored treatment did not reach the analysis"


def test_enrichment_ignores_sources_this_cbom_does_not_have(cbom):
    """`policy init` seeds a documented example asset, and a governance.json may cover
    several inventories — neither may appear in this document's source registry."""
    cfg = _fully_answered(cbom)
    cfg.data["assets"]["some-other-service"] = {"owner": "Someone Else",
                                                "criticality": "high"}
    doc = enrich_cbom(cbom, cfg)
    labels = [json.loads(p["value"])["label"] for p in doc["metadata"]["properties"]
              if p["name"] == "crypto:sourceGovernance"]
    assert labels == ["svc"]


def test_enrichment_keeps_hand_declared_unknowns(cbom):
    """An unknown (OT/IoT) is a real risk-register entry even though no scan found it."""
    cfg = _fully_answered(cbom)
    cfg.data["unknowns"] = [{"asset": "plant-plc", "label": "PLC firmware"}]
    cfg.data["assets"]["plant-plc"] = {"owner": "OT Team", "criticality": "high"}
    doc = enrich_cbom(cbom, cfg)
    labels = {json.loads(p["value"])["label"] for p in doc["metadata"]["properties"]
              if p["name"] == "crypto:sourceGovernance"}
    assert labels == {"svc", "plant-plc"}


def test_conclusive_auto_evidence_does_not_hold_a_level_back(cbom):
    """Auto-evidence is not uniformly 'partial': where the inventory carries a requirement
    outright it counts as met and blocks nothing. Only the supporting evidence — reported
    as partial — keeps a level out of reach. The docs state this, so pin it."""
    cfg = default_config("tr-02102")
    auto = [r for r in camm_evaluate(cbom, cfg)["requirements"] if r["auto"]]
    assert auto, "the fixture evidences nothing automatically"
    statuses = {r["status"] for r in auto}
    assert "met" in statuses, "no auto-evidenced requirement is conclusive any more"
    assert statuses - {"met"}, "every auto-evidenced requirement is now conclusive"

    # a level whose only unmet requirements are met-by-evidence must be reachable without
    # touching those: answer every *non*-met requirement by hand and the level follows
    for r in camm_evaluate(cbom, cfg)["requirements"]:
        if r["status"] != "met":
            cfg.data.setdefault("camm", {})[r["id"]] = {"status": "met"}
    after = camm_evaluate(cbom, cfg)
    assert after["level"] == 4
    # the conclusively evidenced ones were never answered by hand
    conclusive = {r["id"] for r in auto if r["status"] == "met"}
    assert not (conclusive & set(cfg.camm)), "a conclusive requirement needed a manual answer"


def test_only_non_met_auto_evidence_blocks(cbom):
    """The complement: leaving a partial auto-evidenced requirement unanswered blocks."""
    cfg = default_config("tr-02102")
    reqs = camm_evaluate(cbom, cfg)["requirements"]
    partial_auto = [r for r in reqs if r["auto"] and r["status"] != "met"]
    assert partial_auto
    lowest = min(partial_auto, key=lambda r: r["level"])
    for r in reqs:
        if r["status"] != "met" and r["id"] != lowest["id"]:
            cfg.data.setdefault("camm", {})[r["id"]] = {"status": "met"}
    assert camm_evaluate(cbom, cfg)["level"] < lowest["level"]


# --------------------------------------------------------------------------- #
# the enriched CBOM must be readable again — enrich/absorb is a round trip
# --------------------------------------------------------------------------- #
def test_an_enriched_cbom_reproduces_the_assessment_on_its_own(cbom):
    """The point of stamping the record: hand someone the single file and they get the
    same verdict, without the governance.json. Before this worked, the export was
    write-only and an enriched document evaluated as if nothing had been filled in."""
    from shorsight.governance import default_config as blank

    cfg = _fully_answered(cbom)
    doc = enrich_cbom(cbom, cfg)

    def verdict(document, config):
        r = run(document, config)
        tuples = [t for b in ("acute", "quantum")
                  for cell in r.risk["riskMatrix"][b]["cells"] for t in cell["tuples"]]
        return ({t["impactState"] for t in tuples},
                sorted({t["impactLevel"] for t in tuples}),
                sum(1 for t in tuples if t["treatment"]),
                r.camm["level"], r.camm["metCount"])

    with_config = verdict(cbom, cfg)
    alone = verdict(doc, blank("tr-02102"))
    assert alone == with_config, "the enriched document does not stand on its own"
    # and the control: the *raw* CBOM alone must still be empty
    assert verdict(cbom, blank("tr-02102")) != with_config


def test_a_raw_cbom_carries_nothing(cbom):
    from shorsight.governance import overlay_from_cbom
    assert overlay_from_cbom(cbom) == {}


def test_overlay_round_trips_every_section(cbom):
    from shorsight.governance import overlay_from_cbom

    cfg = _fully_answered(cbom)
    ov = overlay_from_cbom(enrich_cbom(cbom, cfg))
    assert ov["assets"]["svc"]["owner"] == "Platform"
    assert ov["assets"]["svc"]["securityObjectives"]["confidentiality"] == 4
    assert ov["assets"]["svc"]["economicDamage"] == 4
    assert ov["assets"]["svc"]["shelfLifeYears"] == 12
    assert all(c["migrationStatus"] == "planned" for c in ov["components"].values())
    assert all(c["vendorDependency"] is True for c in ov["components"].values())
    assert ov["treatments"] and all(t["option"] == "reduce" for t in ov["treatments"].values())
    assert len(ov["camm"]) == 25
    assert ov["risk"]["crqcYear"] == 2040 and ov["risk"]["crqcYearSignatures"] == 2032


def test_an_explicit_config_wins_over_the_document(cbom):
    """The governance.json beside you is the working copy; the document is a snapshot."""
    from shorsight.governance import GovernanceConfig, absorb

    doc = enrich_cbom(cbom, _fully_answered(cbom))
    live = GovernanceConfig.from_dict({
        "risk": {"crqcYear": 2028},
        "assets": {"svc": {"owner": "New Owner"}},
        "treatments": {treatment_key("svc", "MD5"): {"option": "accept", "note": "signed off"}},
    })
    merged = absorb(doc, live)
    assert merged.risk["crqcYear"] == 2028                     # stated -> wins
    assert merged.risk["crqcYearSignatures"] == 2032           # not stated -> from the document
    assert merged.asset("svc")["owner"] == "New Owner"         # stated -> wins
    assert merged.asset("svc")["economicDamage"] == 4          # not stated -> from the document
    assert merged.treatment("svc", "MD5")["option"] == "accept"


def test_absorb_never_mutates_the_config_it_is_given(cbom):
    from shorsight.governance import GovernanceConfig, absorb
    doc = enrich_cbom(cbom, _fully_answered(cbom))
    live = GovernanceConfig.from_dict({})
    before = json.dumps(live.to_dict(), sort_keys=True)
    absorb(doc, live)
    assert json.dumps(live.to_dict(), sort_keys=True) == before


def test_a_hand_edited_document_does_not_crash_the_reader(cbom):
    """Every stamped value is JSON in a string field — a person may well break one."""
    from shorsight.governance import overlay_from_cbom
    doc = enrich_cbom(cbom, _fully_answered(cbom))
    for p in doc["metadata"]["properties"]:
        if p["name"].startswith("crypto:"):
            p["value"] = "{not json"
    for c in doc["components"]:
        for p in c.get("properties", []):
            if p["name"] == "crypto:riskTreatment":
                p["value"] = "[]"
    ov = overlay_from_cbom(doc)          # must not raise
    assert "camm" not in ov and "risk" not in ov


def test_enrich_absorb_enrich_is_stable(cbom):
    """Re-exporting a document that was read back must not change it."""
    from shorsight.governance import GovernanceConfig, absorb

    doc = enrich_cbom(cbom, _fully_answered(cbom))
    again = enrich_cbom(cbom, absorb(doc, GovernanceConfig.from_dict({})))
    assert again == doc
