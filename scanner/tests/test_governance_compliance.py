"""Phase 1 tests: governance config + compliance checker."""
from shorsight.cbom import build_cbom
from shorsight.detectors import PythonDetector
from shorsight.governance import default_config, load_config, run, save_config
from shorsight.governance.compliance import check
from shorsight.knowledge.base import default_knowledge_base


def _cbom(src):
    kb = default_knowledge_base()
    findings = PythonDetector(kb).scan("app.py", src)
    return build_cbom(findings, "app")


_SRC = ("import hashlib\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "hashlib.md5(b'x')\n"
        "hashlib.sha256(b'x')\n"
        "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")


def test_tr02102_flags_md5_and_weak_rsa():
    res = check(_cbom(_SRC), default_config("tr-02102").policy)
    assert not res.compliant
    kinds = {(v.component, v.kind) for v in res.violations}
    assert ("MD5", "DISALLOWED") in kinds          # classically broken / forbidden
    assert ("RSA-2048", "KEY_SIZE") in kinds        # below TR-02102 3000-bit minimum
    # SHA-256 and the AES family must not be flagged
    assert not any(v.component == "SHA-256" for v in res.violations)


def test_compliant_inventory_passes():
    src = "import hashlib\nhashlib.sha256(b'x')\n"
    res = check(_cbom(src), default_config("tr-02102").policy)
    assert res.compliant and res.checked >= 1


def test_blank_policy_still_flags_broken():
    # a blank policy has no allow-list, but classically broken crypto is always flagged
    res = check(_cbom(_SRC), default_config("blank").policy)
    assert any(v.kind == "DISALLOWED" and v.component == "MD5" for v in res.violations)
    # ...and without an allow-list, RSA-2048 is not a NOT_ALLOWED violation
    assert not any(v.kind == "NOT_ALLOWED" for v in res.violations)


def test_requirequantumsafe_flags_rsa():
    cfg = default_config("blank")
    cfg.policy["requireQuantumSafe"] = True
    res = check(_cbom(_SRC), cfg.policy)
    assert any(v.kind == "QUANTUM_NOT_ALLOWED" and v.component == "RSA-2048" for v in res.violations)


def test_config_roundtrip(tmp_path):
    p = tmp_path / "governance.json"
    save_config(str(p), default_config("tr-02102"))
    cfg = load_config(str(p))
    assert cfg.policy["name"].startswith("BSI TR-02102")
    assert cfg.risk["crqcYear"] == 2035
    assert cfg.shelf_life("anything") == 10        # default shelf life


def test_engine_run_compliance_section():
    res = run(_cbom(_SRC), default_config("tr-02102"))
    assert res.compliance["compliant"] is False
    assert res.compliance["checked"] >= 2


# ---- dated transitions / timeline / clause citations / parameter sets ---
def _algo_cbom(name, canon, pset=None, mode=None, family="asymmetric", quantum="unsafe"):
    cp = {"assetType": "algorithm", "algorithmProperties": {}}
    if pset:
        cp["algorithmProperties"]["parameterSetIdentifier"] = str(pset)
    if mode:
        cp["algorithmProperties"]["mode"] = mode
    return {"components": [{
        "type": "cryptographic-asset", "name": canon, "cryptoProperties": cp,
        "properties": [{"name": "crypto:name", "value": name},
                       {"name": "crypto:family", "value": family},
                       {"name": "crypto:classicalStatus", "value": "secure"},
                       {"name": "crypto:quantumStatus", "value": quantum}]}]}


def test_dated_transition_timeline_and_clause():
    pol = default_config("tr-02102").policy
    res = check(_algo_cbom("ECDH", "ECDH"), pol, today_year=2026)
    assert res.compliant                              # still recommended in 2026
    tl = {(t.component, t.year, t.kind) for t in res.timeline}
    assert ("ECDH", 2031, "classical-sunset") in tl
    assert any(t.kind == "quantum-mandate" and t.year == 2030 for t in res.timeline)


def test_dated_transition_becomes_violation_after_sunset():
    pol = default_config("tr-02102").policy
    res = check(_algo_cbom("ECDH", "ECDH"), pol, today_year=2032)   # past the 2031 sunset
    assert not res.compliant
    v = next(v for v in res.violations if v.component == "ECDH")
    assert v.kind == "DEPRECATED" and "2031" in v.detail and v.reference


def test_parameter_set_not_recommended():
    pol = default_config("tr-02102").policy
    res = check(_algo_cbom("ML-KEM", "ML-KEM-512", pset=512, family="post-quantum", quantum="safe"), pol)
    assert any(v.kind == "PARAM_SET" and v.component == "ML-KEM-512" for v in res.violations)
    # the recommended sets pass
    ok = check(_algo_cbom("ML-KEM", "ML-KEM-768", pset=768, family="post-quantum", quantum="safe"), pol)
    assert ok.compliant


def test_aes_ecb_mode_rejected_gcm_ok():
    pol = default_config("tr-02102").policy
    assert any(v.kind == "MODE" for v in
               check(_algo_cbom("AES", "AES-128-ECB", pset=128, mode="ecb", family="symmetric"), pol).violations)
    assert check(_algo_cbom("AES", "AES-256-GCM", pset=256, mode="gcm", family="symmetric"), pol).compliant


def test_waiver_suppresses_violation_until_expiry():
    pol = default_config("tr-02102").policy
    cbom = _algo_cbom("ChaCha20-Poly1305", "ChaCha20-Poly1305", family="symmetric", quantum="safe")
    base = check(cbom, pol, today_year=2026)
    assert not base.compliant                              # NOT_ALLOWED without a waiver

    w = [{"component": "ChaCha20-Poly1305", "reason": "approved internal AEAD",
          "expires": 2028, "approvedBy": "CISO"}]
    ok = check(cbom, pol, today_year=2026, waivers=w)
    assert ok.compliant and len(ok.waived) == 1
    assert ok.waived[0].reason == "approved internal AEAD" and ok.waived[0].expires == 2028

    expired = check(cbom, pol, today_year=2030, waivers=w)   # past 2028
    assert not expired.compliant and not expired.waived


def test_waiver_expiring_soon_flagged():
    pol = default_config("tr-02102").policy
    cbom = _algo_cbom("ChaCha20-Poly1305", "ChaCha20-Poly1305", family="symmetric", quantum="safe")
    r = check(cbom, pol, today_year=2026, waivers=[{"name": "ChaCha20-Poly1305", "reason": "x", "expires": 2027}])
    assert r.compliant and r.waived[0].expiring_soon


def test_sarif_emission():
    from shorsight.governance.sarif import to_sarif
    pol = default_config("tr-02102").policy
    cbom = _cbom(_SRC)                                   # MD5 + RSA-2048
    cr = check(cbom, pol)
    sarif = to_sarif(cbom, cr, "1.2.3")
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "ShorSight"
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {"DISALLOWED", "KEY_SIZE"} <= rule_ids
    res = run["results"]
    assert any(r["ruleId"] == "DISALLOWED" and r["level"] == "error" for r in res)
    # results carry a physical location (file:line) for CI annotations
    loc = res[0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"]


def test_protocol_version_policy():
    pol = default_config("tr-02102").policy

    def proto(canon, classical):
        return {"components": [{"type": "cryptographic-asset", "name": canon,
            "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls"}},
            "properties": [{"name": "crypto:name", "value": canon},
                           {"name": "crypto:family", "value": "protocol"},
                           {"name": "crypto:classicalStatus", "value": classical},
                           {"name": "crypto:quantumStatus", "value": "unknown"}]}]}

    assert any(v.kind == "WEAK_PROTOCOL" for v in check(proto("TLS1.0", "weak"), pol).violations)
    assert any(v.kind == "DISALLOWED" for v in check(proto("SSL3.0", "broken"), pol).violations)
    assert check(proto("TLS1.3", "secure"), pol).compliant     # modern version is fine


def test_classic_mceliece_not_for_new_systems():
    """BSI note (dated 2026-09-29, published 2026-10-01): Classic McEliece stays on the TR-02102 list (hybrid only) but
    should no longer be used in new developments — a DEPRECATED finding, with the source."""
    kb = default_knowledge_base()
    algo = kb.by_canonical("Classic-McEliece-6688128")
    assert algo.classical.value == "weak" and algo.quantum.value == "safe"
    assert "2026-09-29" in algo.rationale and "published 2026-10-01" in algo.rationale
    pol = default_config("tr-02102").policy
    res = check(_algo_cbom("Classic-McEliece", "Classic-McEliece-6688128", quantum="safe"),
                pol, today_year=2026)
    v = next(v for v in res.violations if v.component == "Classic-McEliece-6688128")
    assert v.kind == "DEPRECATED" and "new systems" in v.detail and "hybrid" in v.detail
    assert "since 2026-10-01" in v.detail
    assert "Hinweis_Classic_McEliece" in v.reference
    # the other code-based / lattice KEMs are not affected
    for name, canon, pset in (("ML-KEM", "ML-KEM-768", 768), ("FrodoKEM", "FrodoKEM-976-AES", 976)):
        res = check(_algo_cbom(name, canon, pset=pset, quantum="safe"), pol, today_year=2026)
        assert not res.violations, res.violations


def test_stale_embedded_policy_is_detected_and_refreshed():
    from shorsight.governance import GovernanceConfig, refresh_policy, stale_policy
    cfg = default_config("tr-02102")
    assert stale_policy(cfg) is None                       # the bundled template is current
    old = dict(cfg.data, policy={k: v for k, v in cfg.policy.items() if k != "revision"},
               waivers=[{"component": "RSA-2048", "reason": "legacy", "expires": 2030}])
    old_cfg = GovernanceConfig.from_dict(old)
    assert stale_policy(old_cfg) == ("(none)", cfg.policy["revision"])
    refresh_policy(old_cfg)
    assert stale_policy(old_cfg) is None and old_cfg.waivers   # the rest is kept
    custom = GovernanceConfig.from_dict({"policy": {"name": "Ours", "allowed": []}})
    assert stale_policy(custom) is None                    # a custom policy is never touched
