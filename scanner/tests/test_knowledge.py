"""Integrity of the knowledge base and the bundled policy.

These are the guard rails for data-only changes (a new BSI note, a weakened scheme, a new
standard): they fail when an edit leaves the data inconsistent, so a reviewer only has to
check the *content* of a change against its source.
"""
import json
import re
from importlib import resources

from shorsight.knowledge.base import _norm_key, default_knowledge_base

DATA = "shorsight.knowledge.data"
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_STATUS_CLASSICAL = {"secure", "weak", "broken", "unknown"}
_STATUS_QUANTUM = {"safe", "unsafe", "unknown"}


def _load(name: str) -> dict:
    return json.loads(resources.files(DATA).joinpath(name).read_text("utf-8"))


def _primitive_enum() -> set:
    schema = json.loads(resources.files("shorsight.cbom.schema")
                        .joinpath("bom-1.7.schema.json").read_text("utf-8"))
    props = schema["definitions"]["cryptoProperties"]["properties"]
    return set(props["algorithmProperties"]["properties"]["primitive"]["enum"])


ALGOS = _load("algorithms.json")
POLICY = _load("policy_tr02102.json")
ENTRIES = ALGOS["algorithms"]
BY_CANON = {e["canonical"]: e for e in ENTRIES}


def test_revisions_are_dated_and_in_step():
    assert _DATE.match(ALGOS.get("_revision", "")), "algorithms.json needs a _revision date"
    assert _DATE.match(POLICY.get("revision", "")), "policy needs a revision date"
    # a policy change is a knowledge-base change: its revision may not be newer
    assert POLICY["revision"] <= ALGOS["_revision"]
    assert default_knowledge_base().revision == ALGOS["_revision"]


def test_canonicals_are_unique():
    canon = [e["canonical"] for e in ENTRIES]
    assert len(canon) == len(set(canon)), sorted({c for c in canon if canon.count(c) > 1})


def test_no_alias_points_at_two_entries():
    """The alias index is last-writer-wins: a shared alias silently re-rates an algorithm
    (``sslv3`` once resolved to the generic, unrated TLS entry instead of broken SSL 3.0)."""
    owner: dict[str, str] = {}
    clashes = []
    for e in ENTRIES:
        if not e.get("name_match", True):
            continue
        for alias in {e["canonical"], *e.get("aliases", [])}:
            key = _norm_key(alias)
            if key in owner and owner[key] != e["canonical"]:
                clashes.append((alias, owner[key], e["canonical"]))
            owner.setdefault(key, e["canonical"])
    assert not clashes, clashes


def test_every_canonical_resolves_to_itself():
    kb = default_knowledge_base()
    for e in ENTRIES:
        if e.get("name_match", True):
            assert kb.normalize(e["canonical"]).canonical == e["canonical"], e["canonical"]


def test_entry_fields_are_valid():
    primitives = _primitive_enum() | {"protocol"}
    for e in ENTRIES:
        c = e["canonical"]
        assert e.get("classical", "unknown") in _STATUS_CLASSICAL, c
        assert e.get("quantum", "unknown") in _STATUS_QUANTUM, c
        assert e.get("primitive", "unknown") in primitives, (c, e.get("primitive"))
        lvl = e.get("nist_quantum_level")
        assert lvl is None or lvl in (1, 2, 3, 4, 5), c
        assert e.get("rationale"), f"{c}: every rating needs a rationale"


def test_hybrids_name_existing_components():
    for e in ENTRIES:
        if e.get("family") != "hybrid":
            continue
        comps = e.get("components") or []
        assert len(comps) >= 2, e["canonical"]
        for comp in comps:
            assert comp in BY_CANON or "pre-standard" in comp, (e["canonical"], comp)
        # a hybrid is quantum-safe exactly when it has a post-quantum part
        assert e["quantum"] == "safe", e["canonical"]


def _policy_names() -> set:
    return {_norm_key(e["canonical"]) for e in ENTRIES} | {_norm_key(e.get("name", ""))
                                                           for e in ENTRIES}


def test_policy_names_resolve_to_known_algorithms():
    """A policy entry the knowledge base cannot produce is dead: it can never match."""
    known = _policy_names()
    missing = [a["name"] for a in POLICY["allowed"] if _norm_key(a["name"]) not in known]
    missing += [n for n in POLICY.get("disallowed", []) if _norm_key(n) not in known]
    missing += [p for p in POLICY.get("protocols", {}) if p not in BY_CANON]
    assert not missing, missing


def test_policy_entries_cite_their_source():
    ids = {s["id"] for s in POLICY.get("sources", [])}
    assert ids, "the policy must list its sources"
    for s in POLICY["sources"]:
        assert s.get("url", "").startswith("https://"), s
    for a in POLICY["allowed"]:
        assert a.get("reference"), f"{a['name']}: no reference"
        for year_key in ("until", "untilSignatureOnly"):
            if year_key in a:
                assert 2024 <= a[year_key] <= 2100, (a["name"], year_key)
        if "untilSignatureOnly" in a:
            assert a["untilSignatureOnly"] >= a["until"], a["name"]
    for p, rule in POLICY.get("protocols", {}).items():
        assert rule.get("reference"), p


def test_policy_parameter_sets_match_the_knowledge_base():
    """``parameterSets`` must name sizes the knowledge base actually emits for that family."""
    for a in POLICY["allowed"]:
        psets = a.get("parameterSets")
        if not psets:
            continue
        sizes = set()
        for e in ENTRIES:
            if _norm_key(e.get("name", "")) == _norm_key(a["name"]) or \
                    e["canonical"].startswith(a["name"] + "-"):
                nums = [int(n) for n in re.findall(r"\d+", str(e.get("parameter_set") or ""))]
                if nums:
                    sizes.add(max(nums))
        assert set(psets) <= sizes, (a["name"], psets, sorted(sizes))


def test_p256_is_rated_weak_and_says_why():
    """A precautionary rating: it must name its source and must not claim a public attack."""
    kb = default_knowledge_base()
    for canonical in ("EC-P256", "ECDSA-P256", "ECDH-P256"):
        a = kb.by_canonical(canonical)
        assert a.classical.value == "weak", canonical
        assert "precaution" in a.rationale and "no attack on P-256 is public" in a.rationale
        assert "https://" in a.rationale
    for canonical in ("EC-P384", "X25519", "SecP256r1MLKEM768"):
        assert kb.by_canonical(canonical).classical.value == "secure", canonical
