"""Post-quantum readiness: hybrid key exchange as one asset, the TLS 1.3 group probe, and the
policy reading of hybrids, parameter sets and dated transitions (BSI TR-02102, 2026-01)."""
import json
import socket
import ssl
import struct

import pytest
from shorsight.cbom.builder import build_cbom
from shorsight.detectors.configs import scan_config
from shorsight.governance import default_config
from shorsight.governance.compliance import check
from shorsight.knowledge.base import default_knowledge_base
from shorsight.network import tls_groups
from shorsight.network.tls_scan import parse_testssl_json

KB = default_knowledge_base()
POLICY = default_config("tr-02102").policy


# --------------------------------------------------------------------------- #
# knowledge base: a hybrid is one quantum-safe asset, not "X25519 + a KEM"
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name,canon", [
    ("X25519MLKEM768", "X25519MLKEM768"),                      # TLS 1.3 group (RFC 10024)
    ("mlkem768x25519-sha256", "X25519MLKEM768"),               # OpenSSH 10 default KEX
    ("SecP256r1MLKEM768", "SecP256r1MLKEM768"),
    ("mlkem768nistp256-sha256", "SecP256r1MLKEM768"),
    ("SecP384r1MLKEM1024", "SecP384r1MLKEM1024"),
    ("mlkem1024nistp384-sha384", "SecP384r1MLKEM1024"),
    ("sntrup761x25519-sha512@openssh.com", "sntrup761x25519-sha512"),
    ("X25519Kyber768Draft00", "X25519Kyber768Draft00"),
])
def test_hybrid_names_resolve_to_one_asset(name, canon):
    found = [a.canonical for a in KB.matches_in_name(name)]
    assert found[0] == canon
    assert "X25519" not in found and "EC-P256" not in found
    algo = KB.by_canonical(canon)
    assert algo.quantum.value == "safe" and algo.family == "hybrid"
    assert len(algo.components) == 2


@pytest.mark.parametrize("raw,canon", [
    ("SSLv3", "SSL3.0"), ("PROTOCOL_SSLv3", "SSL3.0"), ("TLSv1", "TLS1.0"),
    ("TLSv1.1", "TLS1.1"), ("TLSv1_2", "TLS1.2"), ("TLSv1.3", "TLS1.3"), ("PROTOCOL_TLS", "TLS"),
])
def test_protocol_spellings_keep_their_version(raw, canon):
    assert KB.matches_in_name(raw)[0].canonical == canon


def test_bsi_named_mechanisms_are_known():
    for name, canon in (("AES-256-GCM-SIV", "AES-256-GCM-SIV"), ("KMAC128", "KMAC128"),
                        ("GMAC", "GMAC"), ("ECGDSA", "ECGDSA"), ("EC-KCDSA", "ECKDSA"),
                        ("ECIES", "ECIES"), ("DLIES", "DLIES"), ("brainpoolP320r1", "EC-BP320"),
                        ("AES-KWP", "AES-KWP"), ("ffdhe3072", "FFDHE-3072"),
                        ("FN-DSA-512", "FN-DSA-512"), ("HQC-256", "HQC-256")):
        assert KB.matches_in_name(name)[0].canonical == canon, name


# --------------------------------------------------------------------------- #
# sources other than the live probe
# --------------------------------------------------------------------------- #
def test_configs_report_hybrid_groups(tmp_path):
    sshd = scan_config(str(tmp_path / "sshd_config"), KB,
                       "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n")
    ossl = scan_config(str(tmp_path / "openssl.cnf"), KB,
                       "[system_default_sect]\nGroups = SecP256r1MLKEM768:X25519MLKEM768:X25519\n")
    assert "X25519MLKEM768" in {f.algorithm.canonical for f in sshd}
    assert {"SecP256r1MLKEM768", "X25519MLKEM768", "X25519"} <= \
        {f.algorithm.canonical for f in ossl}


def test_testssl_groups_are_key_agreement():
    doc = [{"id": "FS_ECDHE_curves", "ip": "192.0.2.1", "port": "443", "severity": "OK",
            "finding": "prime256v1 secp384r1 X25519 X25519MLKEM768"}]
    canon = [f.algorithm.canonical for f in parse_testssl_json(json.dumps(doc), KB)]
    assert canon == ["EC-P256", "EC-P384", "X25519", "X25519MLKEM768"]   # no ECDSA from a curve


def _tls13_server_hello(group: int, hrr: bool) -> bytes:
    exts = struct.pack("!HHH", 0x002B, 2, 0x0304)                      # supported_versions
    share = struct.pack("!H", group) if hrr else struct.pack("!HH", group, 4) + b"\x01" * 4
    exts += struct.pack("!HH", 0x0033, len(share)) + share             # key_share
    random = tls_groups.HRR_RANDOM if hrr else b"\x07" * 32
    body = (b"\x03\x03" + random + b"\x00" + struct.pack("!H", 0x1302) + b"\x00"
            + struct.pack("!H", len(exts)) + exts)
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def test_server_hello_parser():
    res = tls_groups.parse_server_hello(_tls13_server_hello(0x11EC, hrr=True))
    assert res == {"hrr": True, "version": 0x0304, "group": 0x11EC}
    res = tls_groups.parse_server_hello(_tls13_server_hello(0x001D, hrr=False))
    assert res == {"hrr": False, "version": 0x0304, "group": 0x001D}
    assert tls_groups.parse_server_hello(b"\x15\x03\x03\x00\x02\x02\x28") is None   # alert
    assert tls_groups.parse_server_hello(_tls13_server_hello(0x11EC, True)[:20]) is None
    assert tls_groups.parse_server_hello(b"") is None


def test_client_hello_offers_groups_with_empty_key_share():
    hello = tls_groups.client_hello("example.org", [0x11EC, 0x001D])
    assert hello[0] == 0x16 and hello[5] == 0x01                       # handshake, ClientHello
    assert struct.pack("!HHH", 0x0033, 2, 0) in hello                  # key_share: no shares
    assert struct.pack("!HHH", 0x000A, 6, 4) + b"\x11\xec\x00\x1d" in hello
    assert b"example.org" in hello
    assert b"192.0.2.1" not in tls_groups.client_hello("192.0.2.1", [0x001D])   # no SNI for IPs


def test_pcap_reads_the_negotiated_group(tmp_path):
    pytest.importorskip("dpkt")
    from shorsight.network.pcap import scan_pcap
    from test_pcap import _packet, _write_pcap
    p = tmp_path / "tls13.pcap"
    _write_pcap(p, [_packet(_tls13_server_hello(0x11EC, hrr=False), sport=443, dport=50000)])
    fs = [f for f in scan_pcap(str(p)) if f.algorithm]
    hyb = next(f for f in fs if f.algorithm.canonical == "X25519MLKEM768")
    assert "negotiated" in hyb.evidence and hyb.metadata.get("partOf") == ["TLS1.3"]
    assert "TLS1.3" in {f.algorithm.canonical for f in fs}


# --------------------------------------------------------------------------- #
# the live probe, against a local TLS 1.3 server
# --------------------------------------------------------------------------- #
def test_group_probe_live(tmp_path):
    from test_endpoint import tls_server
    with tls_server(tmp_path) as (host, port):
        accepted, preferred = tls_groups.probe_groups(host, port, timeout=3.0)
        fs = tls_groups.group_findings(host, port, KB, accepted, preferred)
    names = {tls_groups.GROUPS[c][0] for c in accepted}
    assert "x25519" in names and preferred in accepted
    if ssl.OPENSSL_VERSION_INFO >= (3, 5):          # OpenSSL 3.5 enables the ML-KEM hybrids
        assert "X25519MLKEM768" in names
    assert all(f.metadata["partOf"] == ["TLS1.3"] for f in fs)
    assert sum(1 for f in fs if f.metadata.get("preferredGroup")) == 1


def test_group_probe_unreachable():
    with socket.socket() as s:                      # a port nothing listens on
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    assert tls_groups.probe_groups("127.0.0.1", port, timeout=1.0) == ([], None)


# --------------------------------------------------------------------------- #
# policy
# --------------------------------------------------------------------------- #
def _asset(canon, name=None, pset=None, family="asymmetric", quantum="unsafe",
           functions=None, classical="secure", asset_type="algorithm"):
    cp = {"assetType": asset_type}
    if asset_type == "algorithm":
        cp["algorithmProperties"] = {"cryptoFunctions": functions or ["unknown"]}
        if pset is not None:
            cp["algorithmProperties"]["parameterSetIdentifier"] = str(pset)
    return {"type": "cryptographic-asset", "name": canon, "cryptoProperties": cp,
            "properties": [{"name": "crypto:name", "value": name or canon},
                           {"name": "crypto:family", "value": family},
                           {"name": "crypto:classicalStatus", "value": classical},
                           {"name": "crypto:quantumStatus", "value": quantum}]}


def _check(*assets, year=2026):
    return check({"components": list(assets)}, POLICY, today_year=year)


def test_bsi_hybrids_are_compliant_x25519_hybrid_gets_a_note():
    res = _check(_asset("SecP256r1MLKEM768", pset=768, family="hybrid", quantum="safe"),
                 _asset("SecP384r1MLKEM1024", pset=1024, family="hybrid", quantum="safe"))
    assert res.compliant and not res.advisories
    res = _check(_asset("X25519MLKEM768", pset=768, family="hybrid", quantum="safe"))
    assert res.compliant                                  # a note, not a violation
    assert [a.component for a in res.advisories] == ["X25519MLKEM768"]
    assert "SecP384r1MLKEM1024" in res.advisories[0].detail
    assert "P256" not in res.advisories[0].detail     # never suggest a P-256 group
    res = _check(_asset("X25519MLKEM768", pset=768, family="hybrid", quantum="safe"),
                 _asset("SecP256r1MLKEM768", pset=768, family="hybrid", quantum="safe"))
    assert res.compliant and not res.advisories       # the BSI variant is offered already
    res = _check(_asset("sntrup761x25519-sha512", name="sntrup761x25519",
                        family="hybrid", quantum="safe"))
    assert [v.kind for v in res.violations] == ["NOT_ALLOWED"]


@pytest.mark.parametrize("canon,name,pset", [
    ("FrodoKEM-640-AES", "FrodoKEM", "640-AES"),            # BSI: 976 and 1344 only
    ("SLH-DSA-SHA2-128s", "SLH-DSA", "SHA2-128s"),          # BSI: 192 and 256 only
    ("ML-DSA-44", "ML-DSA", "44"),
    ("ML-KEM-512", "ML-KEM", "512"),
    ("Classic-McEliece-348864", "Classic-McEliece", "348864"),
])
def test_unrecommended_pqc_parameter_sets_are_flagged(canon, name, pset):
    res = _check(_asset(canon, name=name, pset=pset, family="pqc", quantum="safe"))
    assert "PARAM_SET" in {v.kind for v in res.violations}, res.violations


def test_recommended_pqc_parameter_sets_pass():
    for canon, name, pset in (("FrodoKEM-976-SHAKE", "FrodoKEM", "976-SHAKE"),
                              ("SLH-DSA-SHAKE-256f", "SLH-DSA", "SHAKE-256f"),
                              ("ML-DSA-65", "ML-DSA", "65"), ("ML-KEM-1024", "ML-KEM", "1024")):
        res = _check(_asset(canon, name=name, pset=pset, family="pqc", quantum="safe"))
        assert res.compliant, (canon, res.violations)


def test_dsa_ends_2029():
    tl = _check(_asset("DSA-3072", name="DSA", pset=3072)).timeline
    assert ("DSA-3072", 2029) in {(t.component, t.year) for t in tl}
    assert "DEPRECATED" in {v.kind for v in _check(_asset("DSA-3072", name="DSA", pset=3072),
                                                    year=2030).violations}


def test_rsa_sunset_depends_on_use():
    signing = _check(_asset("RSA-3072", name="RSA", pset=3072, functions=["sign", "verify"]))
    other = _check(_asset("RSA-3072", name="RSA", pset=3072, functions=["encapsulate"]))
    unknown = _check(_asset("RSA-3072", name="RSA", pset=3072))
    year = {r: next(t.year for t in res.timeline if t.component == "RSA-3072")
            for r, res in (("sign", signing), ("enc", other), ("unknown", unknown))}
    assert year == {"sign": 2035, "enc": 2031, "unknown": 2031}


def test_tls12_has_a_2031_sunset_and_undersized_groups_no_timeline():
    res = _check(_asset("TLS1.2", asset_type="protocol"),
                 _asset("FFDHE-2048", name="DH", pset=2048))
    assert ("TLS1.2", 2031) in {(t.component, t.year) for t in res.timeline}
    assert "KEY_SIZE" in {v.kind for v in res.violations}
    assert "FFDHE-2048" not in {t.component for t in res.timeline}
    assert ("TLS1.2", 2031) not in {(t.component, t.year)
                                    for t in _check(_asset("TLS1.3", asset_type="protocol")).timeline}


# --------------------------------------------------------------------------- #
# CBOM output
# --------------------------------------------------------------------------- #
def test_cbom_carries_kb_revision_and_hybrid_components():
    from shorsight.model import AssetType, Finding, Location
    f = Finding(raw="X25519MLKEM768", asset_type=AssetType.ALGORITHM,
                algorithm=KB.by_canonical("X25519MLKEM768"),
                location=Location(file="example.org:443", line=0, source="example.org:443",
                                  source_kind="endpoint"),
                evidence="test", detector="tls-endpoint")
    doc = build_cbom([f], "t", tool_version="0.3.0")
    meta = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
    assert meta["crypto:knowledgeBaseRevision"] == KB.revision
    comp = next(c for c in doc["components"] if c["name"] == "X25519MLKEM768")
    props = {p["name"]: p["value"] for p in comp["properties"]}
    assert props["crypto:hybridComponents"] == "X25519,ML-KEM-768"
    assert props["crypto:quantumStatus"] == "safe"
    pytest.importorskip("jsonschema")
    from shorsight.cbom.validate import validate_cbom
    errors = validate_cbom(doc)
    assert not errors, errors
