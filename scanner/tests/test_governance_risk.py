"""Phase 2 tests: Mosca risk analysis."""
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


def test_high_cve_in_library_makes_asset_acute():
    # AES-256-GCM is quantum-safe + classically secure, but if the library that
    # provides it carries a high/critical CVE the usage is an *acute* risk.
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
    assert aes["category"] == "acute"
    assert "CVE" in aes["summary"]
    assert r["buckets"]["acute"] == 1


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
    cfg.risk["crqcYear"] = 2035
    r = analyze(_cbom([f]), cfg)
    assert r["assets"][0]["deadlineYear"] == 2035
    rsa = next(i for i in r["items"] if i["component"] == "RSA-2048")
    assert rsa["deadlineYear"] == 2035 and rsa["startByYear"] == 2035 - 3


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
    assert _acute_urgency("broken", "unknown") == 4
    assert _acute_urgency("weak", "unknown") == 3
    assert _acute_urgency("secure", "medium") == 2
    assert _acute_urgency("secure", "low") == 1        # urgency 1 is now reachable
    # a minor CVE on a classically-secure, quantum-safe asset enters the acute matrix
    assert _category("secure", "safe", "low") == "acute"
    assert _category("secure", "safe", "medium") == "acute"
    assert _category("secure", "safe", "unknown") == "none"
    # but a quantum-unsafe asset stays in the quantum matrix even with a minor CVE
    assert _category("secure", "unsafe", "medium") == "quantum"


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
