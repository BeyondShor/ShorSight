"""Tests for the CycloneDX `dependencies` graph (library provides / protocol dependsOn).

The graph is what makes the "which library implements which algorithm" relation readable
for a foreign tool: CycloneDX specifies `provides` for exactly that case, whereas the
`crypto:library` property is a ShorSight-private namespace.
"""
import json

from shorsight.cbom import build_cbom
from shorsight.cbom.merge import merge_cboms
from shorsight.cbom.validate import validate_cbom
from shorsight.detectors import PythonDetector
from shorsight.detectors.manual import import_assets
from shorsight.knowledge.base import default_knowledge_base
from shorsight.model import AssetType, Finding, Location


def _graph(cbom):
    return {e["ref"]: e for e in cbom.get("dependencies", [])}


def _scan_cbom(src: str, name: str = "demo"):
    kb = default_knowledge_base()
    findings = PythonDetector(kb).scan("t.py", src)
    for f in findings:
        f.location.source = name
        f.location.source_kind = "local"
    return build_cbom(findings, name, sources=[{"label": name, "kind": "local"}])


# --- edge 1 + 3: library provides algorithm, target depends on library ---------------

def test_library_provides_its_algorithms():
    cbom = _scan_cbom("import hashlib\nhashlib.md5(b'x')\nhashlib.sha256(b'y')\n")
    g = _graph(cbom)
    lib = g["lib/python-stdlib-hashlib"]
    assert set(lib["provides"]) == {"crypto/md5", "crypto/sha-256"}
    assert "dependsOn" not in lib          # a library has no dependencies of its own here


def test_target_depends_on_libraries():
    cbom = _scan_cbom("import hashlib\nhashlib.sha256(b'y')\n", name="demo")
    g = _graph(cbom)
    assert g["target/demo"]["dependsOn"] == ["lib/python-stdlib-hashlib"]


def test_every_component_is_a_node():
    """An *empty* node means "no dependencies"; a *missing* node means "unknown"."""
    cbom = _scan_cbom("import hashlib\nhashlib.md5(b'x')\n")
    refs = {c["bom-ref"] for c in cbom["components"]}
    assert refs <= set(_graph(cbom))
    assert _graph(cbom)["crypto/md5"] == {"ref": "crypto/md5"}


def test_graph_never_dangles():
    cbom = _scan_cbom("import hashlib\nfrom cryptography.hazmat.primitives.asymmetric "
                      "import rsa\nhashlib.md5(b'x')\nrsa.generate_private_key(key_size=2048)\n")
    refs = {c["bom-ref"] for c in cbom["components"]} | {"target/demo"}
    for entry in cbom["dependencies"]:
        assert entry["ref"] in refs
        for ref in entry.get("dependsOn", []) + entry.get("provides", []):
            assert ref in refs, ref


def test_cbom_with_dependencies_is_schema_valid():
    cbom = _scan_cbom("import hashlib\nhashlib.sha256(b'y')\n")
    assert validate_cbom(cbom) == []


def test_no_dependencies_key_without_components():
    assert "dependencies" not in build_cbom([], "empty")


# --- edge 2: protocol dependsOn algorithm (from a detector's `partOf` metadata) -------

def _protocol_findings():
    kb = default_knowledge_base()
    tls = kb.by_canonical("TLS1.2")
    aes = kb.by_canonical("AES-256-GCM")
    loc = Location(file="cap.pcap", line=0, source="cap", source_kind="network")
    return [
        Finding(raw="TLS1.2", asset_type=AssetType.PROTOCOL, algorithm=tls,
                location=loc, evidence="TLS 1.2 negotiated"),
        Finding(raw="suite", asset_type=AssetType.ALGORITHM, algorithm=aes, location=loc,
                evidence="cipher from suite", metadata={"partOf": ["TLS1.2"]}),
    ]


def test_protocol_depends_on_its_negotiated_algorithms():
    cbom = build_cbom(_protocol_findings(), "cap")
    assert _graph(cbom)["crypto/tls1-2"]["dependsOn"] == ["crypto/aes-256-gcm"]


def test_part_of_accepts_a_bare_string():
    findings = _protocol_findings()
    findings[1].metadata = {"partOf": "TLS1.2"}
    assert _graph(build_cbom(findings, "cap"))["crypto/tls1-2"]["dependsOn"] == \
        ["crypto/aes-256-gcm"]


def test_part_of_pointing_at_an_absent_protocol_is_dropped():
    findings = _protocol_findings()[1:]          # the algorithm without its protocol
    g = _graph(build_cbom(findings, "cap"))
    assert "crypto/tls1-2" not in g
    assert g["crypto/aes-256-gcm"] == {"ref": "crypto/aes-256-gcm"}


def test_pcap_ssh_tags_algorithms_with_their_protocol():
    from shorsight.network import pcap
    kb = default_knowledge_base()
    payload = bytearray(b"\x14" + b"\x00" * 16)
    for names in [b"curve25519-sha256", b"ssh-ed25519", b"aes256-gcm@openssh.com",
                  b"aes256-gcm@openssh.com", b"hmac-sha2-256", b"hmac-sha2-256",
                  b"none", b"none", b"", b""]:
        payload += len(names).to_bytes(4, "big") + names
    packet = (len(payload) + 1).to_bytes(4, "big") + b"\x00" + bytes(payload)
    rows = list(pcap._parse_ssh(b"SSH-2.0-OpenSSH_9.6\r\n" + packet, kb))
    algo_rows = [r for r in rows if len(r) > 5 and r[5]]
    assert algo_rows, "no algorithm rows produced"
    assert all(r[5] == {"partOf": ["SSH"]} for r in algo_rows)


# --- merge ---------------------------------------------------------------------------

def test_merge_unions_the_graph_under_one_root():
    a = _scan_cbom("import hashlib\nhashlib.md5(b'x')\n", name="repoA")
    b = _scan_cbom("import hashlib\nhashlib.sha256(b'y')\n", name="repoB")
    g = _graph(merge_cboms([a, b]))
    assert set(g["lib/python-stdlib-hashlib"]["provides"]) == {"crypto/md5", "crypto/sha-256"}
    # the two per-document roots collapse into the merged root
    assert "target/repoa" not in g and "target/repob" not in g
    assert g["target/inventory"]["dependsOn"] == ["lib/python-stdlib-hashlib"]


def test_merged_graph_is_schema_valid_and_never_dangles():
    a = _scan_cbom("import hashlib\nhashlib.md5(b'x')\n", name="repoA")
    b = _scan_cbom("from cryptography.hazmat.primitives.asymmetric import rsa\n"
                   "rsa.generate_private_key(key_size=2048)\n", name="repoB")
    merged = merge_cboms([a, b])
    assert validate_cbom(merged) == []
    refs = {c["bom-ref"] for c in merged["components"]} | {"target/inventory"}
    for entry in merged["dependencies"]:
        assert entry["ref"] in refs
        for ref in entry.get("dependsOn", []) + entry.get("provides", []):
            assert ref in refs, ref


def test_merge_without_graphs_stays_absent():
    plain = {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": []}
    assert "dependencies" not in merge_cboms([plain, plain])


# --- import: the graph is how a foreign CBOM keeps its library attribution ------------

def _import(doc):
    return import_assets("foreign.cbom.json", default_knowledge_base(),
                         json.dumps(doc).encode())


_FOREIGN = {
    "bomFormat": "CycloneDX", "specVersion": "1.7",
    "components": [
        {"type": "cryptographic-asset", "bom-ref": "crypto/aes-256-gcm", "name": "AES-256-GCM",
         "cryptoProperties": {"assetType": "algorithm"}},
        {"type": "library", "bom-ref": "lib/openssl", "name": "OpenSSL"},
    ],
    "dependencies": [
        {"ref": "lib/openssl", "provides": ["crypto/aes-256-gcm"]},
        {"ref": "crypto/aes-256-gcm"},
    ],
}


def test_import_reads_the_providing_library_from_the_graph():
    findings, kind = _import(_FOREIGN)
    assert kind == "imported"
    aes = next(f for f in findings if f.raw == "AES-256-GCM")
    assert aes.library == "OpenSSL"


def test_import_carries_the_library_over_as_its_own_asset():
    findings, _ = _import(_FOREIGN)
    libs = [f for f in findings if f.asset_type == AssetType.LIBRARY]
    assert [f.library for f in libs] == ["OpenSSL"]


def test_import_round_trip_preserves_the_provides_edge():
    findings, _ = _import(_FOREIGN)
    for f in findings:
        f.location.source, f.location.source_kind = "foreign", "imported"
    cbom = build_cbom(findings, "foreign")
    assert _graph(cbom)["lib/openssl"]["provides"] == ["crypto/aes-256-gcm"]


def test_import_without_a_graph_leaves_the_library_unset():
    """No graph means the relation is genuinely unknown — it is not invented."""
    doc = {**_FOREIGN}
    doc.pop("dependencies")
    findings, _ = _import(doc)
    assert all(f.library is None for f in findings)
