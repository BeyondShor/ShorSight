"""Tests for the multi-sheet .xlsx workbook export."""
import io
import xml.etree.ElementTree as ET
import zipfile

from shorsight.cbom import build_cbom
from shorsight.governance import default_config, run
from shorsight.inventory import build_workbook
from shorsight.model import (
    AssetType,
    ClassicalStatus,
    CryptoAlgorithm,
    Finding,
    Location,
    QuantumStatus,
)


def _finding(canon, name, primitive, fam, classical, quantum, src="svc"):
    algo = CryptoAlgorithm(canonical=canon, name=name, primitive=primitive, family=fam,
                           classical=ClassicalStatus(classical), quantum=QuantumStatus(quantum))
    return Finding(raw=canon, asset_type=AssetType.ALGORITHM, algorithm=algo,
                   location=Location(file="f", line=1, source=src, source_kind="repository"),
                   evidence="x")


def _cbom():
    findings = [
        _finding("MD5", "MD5", "hash", "hash", "broken", "unsafe"),
        _finding("RSA-2048", "RSA", "pke", "asymmetric", "secure", "unsafe"),
        _finding("AES-256-GCM", "AES", "ae", "symmetric-block", "secure", "safe"),
    ]
    return build_cbom(findings, "inv", sources=[{"label": "svc", "kind": "repository"}])


def _open(data):
    z = zipfile.ZipFile(io.BytesIO(data))
    assert z.testzip() is None                     # zip integrity
    for n in z.namelist():                         # every XML part is well-formed
        if n.endswith((".xml", ".rels")):
            ET.fromstring(z.read(n))
    return z


def test_workbook_is_valid_and_has_all_sheets():
    cbom = _cbom()
    cfg = default_config("blank")
    cfg.assets["svc"] = {"criticality": "high", "riskOwner": "CISO",
                         "securityObjectives": {"confidentiality": 4, "integrity": 2,
                                                "authenticity": 2, "nonRepudiation": 1},
                         "economicDamage": 2}
    z = _open(build_workbook(cbom, run(cbom, cfg).to_dict()))
    wb = z.read("xl/workbook.xml").decode()
    for sheet in ("Overview", "Inventory", "Libraries", "Compliance", "Risk", "Maturity"):
        assert sheet in wb


def test_risk_sheet_carries_the_new_model():
    cbom = _cbom()
    cfg = default_config("blank")
    cfg.assets["svc"] = {"criticality": "high", "riskOwner": "CISO",
                         "securityObjectives": {"confidentiality": 4, "integrity": 4,
                                                "authenticity": 4, "nonRepudiation": 4},
                         "economicDamage": 4}
    z = _open(build_workbook(cbom, run(cbom, cfg).to_dict()))
    # sheet order: Overview, Inventory, Libraries&Network, Compliance, Risk, Maturity
    risk_xml = z.read("xl/worksheets/sheet5.xml").decode()
    assert "RSA-2048" in risk_xml and "very high" in risk_xml     # object + BSI category
    assert "CISO" in risk_xml                                     # risk owner flows in


def test_workbook_without_governance_has_only_core_sheets():
    z = _open(build_workbook(_cbom(), None))
    wb = z.read("xl/workbook.xml").decode()
    assert "Inventory" in wb and "Libraries" in wb
    assert "Risk" not in wb and "Compliance" not in wb
