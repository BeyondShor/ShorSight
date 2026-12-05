"""Tests for manual asset entry + CBOM import (Tier C)."""
import json

from shorsight.detectors.manual import import_assets, is_manifest
from shorsight.knowledge.base import default_knowledge_base


def _imp(obj):
    return import_assets("f.json", default_knowledge_base(), json.dumps(obj).encode())


def test_is_manifest():
    assert is_manifest("crypto-assets.json") and is_manifest("x.cbom.json")
    assert is_manifest("CBOM.json") and not is_manifest("package.json")


def test_manual_assets_with_risk_and_provenance():
    findings, kind = _imp({"assets": [
        {"algorithm": "RSA-2048", "where": "Thales Luna HSM", "note": "root key"},
        {"protocol": "TLS1.2", "where": "legacy gateway"},
    ]})
    assert kind == "manual"
    by = {f.algorithm.canonical: f for f in findings}
    assert by["RSA-2048"].algorithm.quantum.value == "unsafe"
    assert by["RSA-2048"].location.file == "Thales Luna HSM"
    assert by["TLS1.2"].asset_type.value == "protocol"


def test_unknown_algorithm_kept_as_quantum_unknown():
    findings, _ = _imp([{"algorithm": "VendorCipher-X", "where": "appliance"}])
    assert findings[0].algorithm.quantum.value == "unknown"
    assert findings[0].algorithm.canonical == "VendorCipher-X"


def test_bare_list_form():
    findings, kind = _imp([{"algorithm": "AES-256-GCM", "where": "db"}])
    assert kind == "manual" and findings[0].algorithm.canonical == "AES-256-GCM"


def test_cbom_import():
    cbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "cryptographic-asset", "name": "Ed25519",
         "cryptoProperties": {"assetType": "algorithm"},
         "evidence": {"occurrences": [{"location": "repo::src/sign.rs", "line": 12}]}},
        {"type": "library", "name": "ignored-lib"},
    ]}
    findings, kind = _imp(cbom)
    assert kind == "imported"
    assert len(findings) == 1 and findings[0].algorithm.canonical == "Ed25519"
    assert findings[0].location.file == "repo::src/sign.rs"


def test_not_an_assets_file():
    assert _imp({"name": "package", "dependencies": {}}) == ([], "")
