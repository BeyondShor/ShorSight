"""The governance overlay stamped into the CBOM makes the export a complete MV-CBOM record."""
from shorsight.cbom import build_cbom
from shorsight.cbom.validate import validate_cbom
from shorsight.governance import GovernanceConfig, enrich_cbom
from shorsight.model import (
    AssetType,
    ClassicalStatus,
    CryptoAlgorithm,
    Finding,
    Location,
    QuantumStatus,
)


def _cbom():
    algo = CryptoAlgorithm(canonical="RSA-2048", name="RSA", primitive="pke",
                           family="asymmetric", classical=ClassicalStatus.SECURE,
                           quantum=QuantumStatus.UNSAFE)
    f = Finding(raw="RSA-2048", asset_type=AssetType.ALGORITHM, algorithm=algo,
                location=Location(file="f.py", line=1, source="pay", source_kind="repo"),
                evidence="x")
    return build_cbom([f], "t", sources=[{"label": "pay", "kind": "repo"}])


def _props(cbom, name):
    c = next(c for c in cbom["components"] if c.get("name") == name)
    return {p["name"]: p["value"] for p in c.get("properties", [])}


def _cfg():
    return GovernanceConfig.from_dict({
        "assets": {"pay": {"owner": "Team Alpha", "riskOwner": "CISO",
                           "dataClassification": "restricted", "criticality": "high"}},
        "components": {"RSA-2048": {"migrationStatus": "planned", "vendorDependency": True}},
    })


def test_enrich_stamps_mv_cbom_fields_and_stays_valid():
    enriched = enrich_cbom(_cbom(), _cfg())
    assert not validate_cbom(enriched)                 # still CycloneDX 1.7 valid
    p = _props(enriched, "RSA-2048")
    assert p["crypto:owner"] == "Team Alpha"
    assert p["crypto:dataClassification"] == "restricted"
    assert p["crypto:migrationStatus"] == "planned"
    assert p["crypto:vendorDependency"] == "true"
    # per-source registry (riskOwner/criticality) lands in metadata
    sg = [x["value"] for x in enriched["metadata"]["properties"]
          if x["name"] == "crypto:sourceGovernance"]
    assert sg and "CISO" in sg[0]


def test_enrich_is_idempotent_and_non_destructive():
    cfg = _cfg()
    once = enrich_cbom(_cbom(), cfg)
    twice = enrich_cbom(once, cfg)
    # no duplicate owner property after a second pass
    owners = [p for p in twice["components"][0]["properties"] if p["name"] == "crypto:owner"]
    assert len(owners) == 1
    # original is untouched (deep-copied)
    base = _cbom()
    enrich_cbom(base, cfg)
    assert all(p["name"] != "crypto:owner" for p in base["components"][0].get("properties", []))


def test_enrich_no_config_adds_nothing():
    plain = GovernanceConfig.from_dict({})
    enriched = enrich_cbom(_cbom(), plain)
    p = _props(enriched, "RSA-2048")
    assert "crypto:owner" not in p and "crypto:migrationStatus" not in p
