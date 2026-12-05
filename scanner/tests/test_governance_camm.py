"""Phase 4 tests: CAMM maturity."""
from shorsight.cbom import build_cbom
from shorsight.detectors import PythonDetector
from shorsight.governance import default_config
from shorsight.governance.camm import evaluate
from shorsight.knowledge.base import default_knowledge_base


def _cbom(src="import hashlib\nhashlib.sha256(b'x')\n"):
    findings = PythonDetector(default_knowledge_base()).scan("a.py", src)
    return build_cbom(findings, "app")


def test_auto_evidence_inventory_and_algorithm_ids():
    res = evaluate(_cbom(), default_config("tr-02102"))
    by = {r["id"]: r for r in res["requirements"]}
    assert by["1.4"]["status"] == "met" and by["1.4"]["auto"]      # Cryptography Inventory
    assert by["3.0"]["status"] == "partial" and by["3.0"]["auto"]  # policy specified (not full)
    assert by["1.4"]["acceptance"] and by["1.4"]["example"]        # detail fields present


def test_auto_evidence_algorithm_ids_exclusion_security():
    # SHA-256 has an OID -> 2.1 met; TR-02102 disallows algos -> 2.3 partial;
    # no broken/weak algo or high CVE -> 3.5 partial (clean, full audit still manual)
    res = evaluate(_cbom(), default_config("tr-02102"))
    by = {r["id"]: r for r in res["requirements"]}
    assert by["2.1"]["status"] == "met" and by["2.1"]["auto"]
    assert by["2.3"]["status"] == "partial" and by["2.3"]["auto"]
    assert by["3.5"]["status"] == "partial" and by["3.5"]["auto"]


def test_security_auto_evidence_fails_on_broken_algorithm():
    res = evaluate(_cbom("import hashlib\nhashlib.md5(b'x')\n"), default_config("tr-02102"))
    by = {r["id"]: r for r in res["requirements"]}
    assert by["3.5"]["status"] == "no" and by["3.5"]["auto"]       # MD5 present -> not secure


def test_default_level_zero_without_manual_answers():
    # L1 needs 1.0–1.4 all met; 1.1/1.2/1.3 are manual+unanswered -> level 0
    res = evaluate(_cbom(), default_config("tr-02102"))
    assert res["level"] == 0 and res["levelName"] == "Initial"
    assert any(g["id"] in ("1.1", "1.2", "1.3") for g in res["gaps"])


def test_manual_answers_raise_level():
    cfg = default_config("tr-02102")
    for rid in ("1.0", "1.1", "1.2", "1.3"):    # 1.4 auto-met; complete L1 manually
        cfg.camm[rid] = {"status": "met", "note": "documented"}
    res = evaluate(_cbom(), cfg)
    assert res["level"] == 1 and res["nextLevel"] == 2


def test_manual_overrides_auto():
    cfg = default_config("tr-02102")
    cfg.camm["1.4"] = {"status": "no", "note": "not really maintained"}
    res = evaluate(_cbom(), cfg)
    by = {r["id"]: r for r in res["requirements"]}
    assert by["1.4"]["status"] == "no" and not by["1.4"]["auto"]
