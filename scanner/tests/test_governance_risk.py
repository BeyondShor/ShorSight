"""Phase 2 tests: Mosca risk analysis."""
from datetime import date

import pytest
from shorsight.cbom import build_cbom
from shorsight.governance import default_config
from shorsight.governance.risk import analyze
from shorsight.model import (
    AssetType,
    ClassicalStatus,
    CryptoAlgorithm,
    Finding,
    Location,
    QuantumStatus,
)

YEAR = date.today().year


def _finding(canon, name, primitive, fam, classical, quantum, src="svc"):
    algo = CryptoAlgorithm(canonical=canon, name=name, primitive=primitive, family=fam,
                           classical=ClassicalStatus(classical), quantum=QuantumStatus(quantum))
    return Finding(raw=canon, asset_type=AssetType.ALGORITHM, algorithm=algo,
                   location=Location(file="f", line=1, source=src, source_kind="repository"),
                   evidence="x")


def _cbom(findings, sources=None):
    return build_cbom(findings, "inv", sources=sources or [{"label": "svc", "kind": "repository"}])


def test_three_buckets():
    findings = [
        _finding("MD5", "MD5", "hash", "hash", "broken", "unsafe"),          # acute
        _finding("RSA-2048", "RSA", "pke", "asymmetric", "secure", "unsafe"),  # quantum
        _finding("AES-256-GCM", "AES", "ae", "symmetric-block", "secure", "safe"),  # none
    ]
    r = analyze(_cbom(findings), default_config("blank"))
    assert r["buckets"] == {"acute": 1, "quantum": 1, "none": 1}


def test_mosca_hndl_urgency_depends_on_shelf_life():
    findings = [_finding("RSA-2048", "RSA", "pke", "asymmetric", "secure", "unsafe", src="archive")]
    cfg = default_config("blank")
    cfg.risk["crqcYear"] = 2035                          # window ~9y from 2026
    cfg.assets["archive"] = {"shelfLifeYears": 20}        # 20+3=23 > 9 -> urgent
    r = analyze(_cbom(findings, [{"label": "archive", "kind": "repository"}]), cfg)
    rsa = next(i for i in r["items"] if i["component"] == "RSA-2048")
    assert rsa["category"] == "quantum" and rsa["urgent"] is True
    assert any(a["asset"] == "archive" and a["urgent"] for a in r["assets"])


def test_signature_urgency_ignores_shelf_life():
    # ECDSA used for signatures: long shelf-life must NOT make it HNDL-urgent;
    # urgency is migration-time vs window only.
    findings = [_finding("ECDSA-P256", "ECDSA", "signature", "asymmetric", "secure", "unsafe", src="api")]
    cfg = default_config("blank")
    cfg.risk["crqcYear"] = 2100                          # window huge -> Y < window -> not urgent
    cfg.assets["api"] = {"shelfLifeYears": 50}
    r = analyze(_cbom(findings, [{"label": "api", "kind": "repository"}]), cfg)
    ec = next(i for i in r["items"] if i["component"] == "ECDSA-P256")
    assert ec["category"] == "quantum" and ec["role"] == "signature" and ec["urgent"] is False


def test_library_cve_is_a_risk_of_the_library_not_of_its_algorithms():
    # a CVE in OpenSSL is a reason to patch OpenSSL, it does not make AES-256-GCM weak
    cbom = {
        "metadata": {"properties": [{"name": "crypto:source", "value": "svc (repository)"}]},
        "components": [{
            "type": "cryptographic-asset", "name": "AES-256-GCM",
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "ae"}},
            "properties": [
                {"name": "crypto:name", "value": "AES"},
                {"name": "crypto:quantumStatus", "value": "safe"},
                {"name": "crypto:classicalStatus", "value": "secure"},
                {"name": "crypto:source", "value": "svc (repository)"},
                {"name": "crypto:library", "value": "OpenSSL"},
            ],
        }],
        "vulnerabilities": [{
            "id": "CVE-0000-0001", "ratings": [{"severity": "high"}],
            "affects": [{"ref": "lib/openssl"}],
        }],
    }
    r = analyze(cbom, default_config("blank"))
    aes = next(i for i in r["items"] if i["component"] == "AES-256-GCM")
    lib = next(i for i in r["items"] if i["kind"] == "library")
    assert aes["category"] == "none"
    assert lib["component"] == "OpenSSL" and lib["category"] == "acute"
    assert lib["cves"][0]["id"] == "CVE-0000-0001" and lib["algorithms"] == ["AES-256-GCM"]
    assert r["buckets"] == {"acute": 1, "quantum": 0, "none": 1}
    assert _tuple(r, "acute", "OpenSSL")["urgency"] == 3

    # a VEX statement that the product is not affected takes it off the list again
    cbom["vulnerabilities"][0]["analysis"] = {"state": "not_affected"}
    assert analyze(cbom, default_config("blank"))["buckets"]["acute"] == 0


def test_qer_owner_and_manual_fields_flow_through():
    """QER: asset owner/riskOwner/dataClassification + per-component migration/vendor overlay."""
    from shorsight.governance import GovernanceConfig
    findings = [_finding("RSA-2048", "RSA", "pke", "asymmetric", "secure", "unsafe", src="pay")]
    cfg = GovernanceConfig.from_dict({
        "assets": {"pay": {"owner": "Team Alpha", "riskOwner": "CISO",
                           "dataClassification": "restricted", "shelfLifeYears": 15}},
        "components": {"RSA-2048": {"migrationStatus": "planned", "vendorDependency": True}},
    })
    r = analyze(_cbom(findings, [{"label": "pay", "kind": "repository"}]), cfg)
    a = next(a for a in r["assets"] if a["asset"] == "pay")
    assert a["owner"] == "Team Alpha" and a["riskOwner"] == "CISO"
    assert a["dataClassification"] == "restricted"
    rsa = next(i for i in r["items"] if i["component"] == "RSA-2048")
    assert rsa["migrationStatus"] == "planned" and rsa["vendorDependency"] is True


def test_qer_deadline():
    # quantum-unsafe asset -> CRQC deadline (confidentiality horizon)
    f = _finding("RSA-2048", "RSA", "pke", "asymmetric", "secure", "unsafe")
    cfg = default_config("blank")
    cfg.risk["crqcYear"] = YEAR + 9
    cfg.assets["svc"] = {"shelfLifeYears": 2}
    r = analyze(_cbom([f]), cfg)
    # data that must stay secret for 2 years has to be protected 2 years before the CRQC
    assert r["assets"][0]["deadlineYear"] == YEAR + 7
    rsa = next(i for i in r["items"] if i["component"] == "RSA-2048")
    assert (rsa["deadlineYear"], rsa["startByYear"], rsa["overdue"]) == (YEAR + 7, YEAR + 4, False)

    cfg.assets["svc"] = {"shelfLifeYears": 25}          # Z - X lies in the past: due now
    rsa = next(i for i in analyze(_cbom([f]), cfg)["items"] if i["component"] == "RSA-2048")
    assert (rsa["deadlineYear"], rsa["startByYear"], rsa["overdue"]) == (YEAR, YEAR, True)


def test_manual_unknown_is_quantum():
    cfg = default_config("blank")
    cfg.unknowns.append({"label": "PLC S7 (OT)", "info": "proprietary", "asset": "ot-net"})
    r = analyze(_cbom([]), cfg)
    assert r["buckets"]["quantum"] >= 1
    assert r["unknowns"][0]["category"] == "quantum" and r["unknowns"][0]["label"].startswith("PLC")


# --- BSI-200-3 risk matrix / impact model -------------------------------------------

def _tuple(r, regime, component):
    for c in r["riskMatrix"][regime]["cells"]:
        for t in c["tuples"]:
            if t["component"] == component:
                return t
    return None


def _assessed(cfg, label="svc", crit="high",
              objectives=(3, 2, 2, 1), economic=2):
    keys = ("confidentiality", "integrity", "authenticity", "nonRepudiation")
    cfg.assets[label] = {"criticality": crit,
                         "securityObjectives": dict(zip(keys, objectives)),
                         "economicDamage": economic}


def test_impact_is_max_of_relevant_objectives_and_economic_damage():
    cfg = default_config("blank")
    _assessed(cfg, objectives=(3, 2, 2, 1), economic=2)   # conf=3 drives encryption; econ=2
    r = analyze(_cbom([_finding("RSA-2048", "RSA", "pke", "asymmetric", "secure", "unsafe")]), cfg)
    t = _tuple(r, "quantum", "RSA-2048")
    assert t["impactLevel"] == 3 and t["impactState"] == "confirmed"


def test_role_selects_relevant_objectives():
    # confidentiality is high, but a signature must not inherit it — it serves I/A/NR only.
    cfg = default_config("blank")
    _assessed(cfg, objectives=(4, 1, 1, 1), economic=1)
    findings = [_finding("RSA-2048", "RSA", "pke", "asymmetric", "secure", "unsafe"),
                _finding("ECDSA-P256", "ECDSA", "signature", "asymmetric", "secure", "unsafe")]
    r = analyze(_cbom(findings), cfg)
    assert _tuple(r, "quantum", "RSA-2048")["impactLevel"] == 4       # confidentiality=4
    assert _tuple(r, "quantum", "ECDSA-P256")["impactLevel"] == 1     # ignores confidentiality


def test_impact_provisional_from_criticality_when_unassessed():
    cfg = default_config("blank")
    cfg.assets["svc"] = {"criticality": "high"}          # no Schutzziele / economic damage set
    r = analyze(_cbom([_finding("RSA-2048", "RSA", "pke", "asymmetric", "secure", "unsafe")]), cfg)
    t = _tuple(r, "quantum", "RSA-2048")
    assert t["impactState"] == "provisional" and t["impactLevel"] == 3


def test_guardrail_bars_transfer_and_accept_at_impact_four():
    # economic damage alone (=4) drives the impact to 4 → transfer & accept barred.
    cfg = default_config("blank")
    _assessed(cfg, objectives=(1, 1, 1, 1), economic=4)
    r = analyze(_cbom([_finding("RSA-2048", "RSA", "pke", "asymmetric", "secure", "unsafe")]), cfg)
    t = _tuple(r, "quantum", "RSA-2048")
    assert t["impactLevel"] == 4
    assert t["allowedTreatments"] == ["avoid", "reduce"]


def test_lower_impact_allows_all_treatments():
    cfg = default_config("blank")
    _assessed(cfg, objectives=(2, 2, 2, 2), economic=2)
    r = analyze(_cbom([_finding("RSA-2048", "RSA", "pke", "asymmetric", "secure", "unsafe")]), cfg)
    t = _tuple(r, "quantum", "RSA-2048")
    assert t["allowedTreatments"] == ["avoid", "reduce", "transfer", "accept"]


def test_two_matrices_split_by_regime_with_full_grids():
    findings = [_finding("MD5", "MD5", "hash", "hash", "broken", "unsafe"),           # acute
                _finding("RSA-2048", "RSA", "pke", "asymmetric", "secure", "unsafe")]  # quantum
    r = analyze(_cbom(findings), default_config("blank"))
    rm = r["riskMatrix"]
    assert len(rm["acute"]["cells"]) == 16 and len(rm["quantum"]["cells"]) == 16
    assert _tuple(r, "acute", "MD5") is not None
    assert _tuple(r, "quantum", "RSA-2048") is not None
    assert _tuple(r, "acute", "RSA-2048") is None       # quantum item is not in the acute matrix


def test_bsi_category_extremes():
    from shorsight.governance.risk import _risk_category
    assert _risk_category(1, 1)[0] == "low"
    assert _risk_category(4, 4)[0] == "very high"
    assert _risk_category(4, 4)[1] == 4


def test_acute_urgency_spans_full_range():
    from shorsight.governance.risk import _acute_urgency, _category
    assert _acute_urgency("broken") == 4
    assert _acute_urgency("weak") == 3
    assert [_acute_urgency("", s) for s in ("critical", "high", "medium", "low")] == [4, 3, 2, 1]
    assert _category("secure", "safe") == "none"
    assert _category("secure", "unsafe") == _category("unknown", "unknown") == "quantum"


def test_decided_by_defaults_to_risk_owner():
    cfg = default_config("blank")
    cfg.assets["svc"] = {"riskOwner": "CISO"}
    r = analyze(_cbom([_finding("RSA-2048", "RSA", "pke", "asymmetric", "secure", "unsafe")]), cfg)
    assert _tuple(r, "quantum", "RSA-2048")["decidedBy"] == "CISO"


def test_per_asset_migration_years_override_affects_urgency():
    cfg = default_config("blank")
    # a signature is urgent only if Y > years-until-CRQC(sig); a large per-asset Y forces urgency
    cfg.assets["svc"] = {"migrationYears": 40}
    r = analyze(_cbom([_finding("ECDSA-P256", "ECDSA", "signature", "asymmetric",
                                "secure", "unsafe")]), cfg)
    assert _tuple(r, "quantum", "ECDSA-P256")["urgency"] == 4       # overdue


# --- 0.5.0: role, tipping year, one deadline, certificates, exposure, progress -------

def _rsa(functions=None, src="svc", file="f"):
    f = _finding("RSA-3072", "RSA", "pke", "asymmetric", "secure", "unsafe", src)
    f.location.file = file
    f.metadata = {"functions": functions} if functions else {}
    return f


def _item(findings, cfg=None, sources=None, name="RSA-3072"):
    r = analyze(_cbom(findings, sources), cfg or default_config())
    return next(i for i in r["items"] if i["component"] == name), r


def test_matrix_is_the_one_of_bsi_standard_200_3():
    from shorsight.governance.risk import _BSI
    assert _BSI == [["low", "low", "low", "low"],
                    ["low", "low", "medium", "high"],
                    ["medium", "medium", "high", "very high"],
                    ["medium", "high", "very high", "very high"]]


def test_rsa_that_only_signs_is_a_signature_risk():
    signs, _ = _item([_rsa(["sign", "verify"])])
    assert signs["role"] == "signature" and "decrypted later" not in signs["mosca"]
    assert signs["policyUntil"] == 2035
    for functions in (["encrypt"], ["sign", "encrypt"], None):      # unknown counts as the worst
        assert _item([_rsa(functions)])[0]["role"] == "confidentiality"
        assert _item([_rsa(functions)])[0]["policyUntil"] == 2031


def test_role_is_judged_per_source():
    two = [{"label": "ca", "kind": "repository"}, {"label": "mail", "kind": "repository"}]
    item, r = _item([_rsa(["sign"], "ca"), _rsa(["encrypt"], "mail")], sources=two)
    roles = {t["asset"]: t["role"] for c in r["riskMatrix"]["quantum"]["cells"] for t in c["tuples"]}
    assert roles == {"ca": "signature", "mail": "confidentiality"}
    assert item["role"] == "confidentiality"


def test_risk_and_compliance_give_the_same_date():
    from shorsight.governance import run
    cfg = default_config()
    cfg.risk["defaultShelfLifeYears"] = 0
    cfg.risk["crqcYear"] = 2040
    res = run(_cbom([_rsa(["encrypt"])]), cfg)
    entry = next(t for t in res.compliance["timeline"] if t["component"] == "RSA-3072")
    item = next(i for i in res.risk["items"] if i["component"] == "RSA-3072")
    assert entry["year"] == item["policyUntil"] == item["deadlineYear"] == 2031
    assert item["deadlineBasis"] == "policy"


@pytest.mark.parametrize(("shelf_life", "urgency", "urgent"), [
    (0, 1, False), (3, 2, False), (4, 3, False), (10, 3, True), (25, 4, True)])
def test_urgency_and_tipping_year(shelf_life, urgency, urgent):
    cfg = default_config("blank")
    cfg.risk.update(crqcYear=YEAR + 9, crqcYearLate=YEAR + 14)
    cfg.risk["defaultShelfLifeYears"] = shelf_life
    item, r = _item([_rsa(["encrypt"])], cfg)
    assert item["tippingYear"] == YEAR + shelf_life + 3 and item["urgent"] is urgent
    assert _tuple(r, "quantum", "RSA-3072")["urgency"] == urgency
    assert str(item["tippingYear"]) in item["mosca"]


def _certificate(until_year, file):
    return Finding(raw=f"CN={file}", asset_type=AssetType.CERTIFICATE, algorithm=None,
                   location=Location(file=file, line=0, source="svc", source_kind="certificate"),
                   evidence="x", metadata={"subjectName": f"CN={file}", "serialNumber": file,
                                           "notValidAfter": f"{until_year}-01-31T00:00:00+00:00",
                                           "subjectPublicKeyAlgorithm": "RSA-3072"})


def test_certificate_lifetime_separates_a_root_from_a_leaf():
    cfg = default_config("blank")
    cfg.risk["crqcYearSignatures"] = YEAR + 5
    def rate(years, file):
        return _item([_rsa(["sign"], file=file), _certificate(YEAR + years, file)], cfg)
    leaf, r_leaf = rate(1, "leaf")
    root, r_root = rate(20, "root")
    assert leaf["outlivesCrqc"] is False and "renewal is enough" in leaf["mosca"]
    assert root["outlivesCrqc"] is True and "CN=root stays valid until" in root["mosca"]
    assert (_tuple(r_leaf, "quantum", "RSA-3072")["urgency"],
            _tuple(r_root, "quantum", "RSA-3072")["urgency"]) == (2, 3)


def test_what_is_seen_on_the_wire_comes_first():
    a, b = _rsa(["encrypt"], "code"), _rsa(["encrypt"], "host:443")
    b.algorithm = _finding("DH-3072", "DH", "key-agree", "asymmetric", "secure", "unsafe").algorithm
    b.algorithm.canonical = "Z-DH"
    _, r = _item([a, b], sources=[{"label": "code", "kind": "repository"},
                                  {"label": "host:443", "kind": "endpoint"}])
    assert [(i["component"], i["exposure"]) for i in r["items"]] == [
        ("Z-DH", "network"), ("RSA-3072", "code")]


def test_migration_status_changes_the_risk():
    def rate(status):
        cfg = default_config("blank")
        cfg.data["components"] = {"RSA-3072": {"migrationStatus": status}}
        item, r = _item([_rsa(["encrypt"])], cfg)
        return item, r["progress"], _tuple(r, "quantum", "RSA-3072")["urgency"]
    item, progress, urgency = rate("hybrid")
    assert (item["mitigated"], item["urgent"], item["deadlineYear"], urgency) == (True, False, None, 1)
    assert progress == {"open": 0, "mitigated": 1, "conflicts": 0}
    item, progress, urgency = rate("pqc-only")      # claimed done, but the scan still finds it
    assert item["statusConflict"] and item["urgent"] and "still finds it" in item["mosca"]
    assert progress == {"open": 1, "mitigated": 0, "conflicts": 1}
    assert rate("in-progress")[0]["urgent"]


def test_hashes_have_no_harvest_now_decrypt_later():
    item, _ = _item([_finding("GOST-H", "GOST-H", "hash", "hash", "secure", "unknown")],
                    default_config("blank"), name="GOST-H")
    assert item["role"] == "integrity" and "decrypted later" not in item["mosca"]


def test_use_declared_as_not_security_relevant_is_no_risk():
    from shorsight.governance import run
    md5 = _finding("MD5", "MD5", "hash", "hash", "broken", "unsafe")
    md5.metadata = {"nonSecurity": True}
    res = run(_cbom([md5]), default_config())
    assert res.risk["buckets"] == {"acute": 0, "quantum": 0, "none": 1}
    assert res.compliance["compliant"] and res.compliance["advisories"]
    other = _finding("MD5", "MD5", "hash", "hash", "broken", "unsafe")
    other.location.line = 2                            # one real use is enough to count again
    assert run(_cbom([md5, other]), default_config()).risk["buckets"]["acute"] == 1


def test_a_file_that_does_not_show_the_use_keeps_the_stricter_role():
    item, _ = _item([_rsa(["sign"], file="a"), _rsa(None, file="b")])
    assert item["role"] == "confidentiality"
