"""Tests for merging several CBOMs into one inventory (provenance preserved)."""
import copy
import json

from shorsight.cbom.merge import merge_cboms
from shorsight.cbom.validate import validate_cbom


def _cbom(source_label, kind, occ_loc, name="SHA-256", ref="crypto/sha-256", deps=False):
    cbom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"properties": [{"name": "crypto:source", "value": f"{source_label} ({kind})"}],
                     "component": {"type": "application", "bom-ref": "t", "name": source_label}},
        "components": [{
            "type": "cryptographic-asset", "bom-ref": ref, "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}},
            "properties": [{"name": "crypto:source", "value": source_label}],
            "evidence": {"occurrences": [{"location": f"{source_label}::{occ_loc}", "line": 1}]},
        }],
    }
    if deps:
        cbom["dependencies"] = [{"ref": "t", "dependsOn": [ref]}, {"ref": ref, "dependsOn": []}]
    return cbom


def test_merge_unions_sources_and_occurrences():
    a = _cbom("repoA", "repo", "a.py")
    b = _cbom("capB", "network", "10.0.0.1:443")
    merged = merge_cboms([a, b])

    sha = [c for c in merged["components"] if c["name"] == "SHA-256"]
    assert len(sha) == 1                                   # same asset, merged
    srcs = {p["value"] for p in sha[0]["properties"] if p["name"] == "crypto:source"}
    assert srcs == {"repoA", "capB"}                       # provenance unioned
    assert len(sha[0]["evidence"]["occurrences"]) == 2     # occurrences from both

    msrc = {p["value"] for p in merged["metadata"]["properties"] if p["name"] == "crypto:source"}
    assert msrc == {"repoA (repo)", "capB (network)"}
    assert merged["metadata"]["component"]["name"] == "inventory (2 sources)"


def test_merged_cbom_is_schema_valid():
    merged = merge_cboms([_cbom("repoA", "repo", "a.py"), _cbom("capB", "network", "x:443")])
    assert validate_cbom(merged) == []


_VOLATILE = ("serialNumber", "timestamp")


def _canon(obj):
    """Order-independent form, without the fields that differ on every call."""
    if isinstance(obj, dict):
        return sorted((k, _canon(v)) for k, v in obj.items() if k not in _VOLATILE)
    if isinstance(obj, list):
        return sorted(json.dumps(_canon(x), default=str) for x in obj)
    return obj


def _merge(*cboms):
    """merge_cboms folds into a shallow copy of its input, so hand it fresh ones."""
    return _canon(merge_cboms([copy.deepcopy(c) for c in cboms]))


# E9 promises that partial inventories combine losslessly. These two tests hold the
# algebra that horizontal decomposition rests on: scanning a repository per subtree and
# merging afterwards has to yield what one pass over the whole tree would have yielded.
def test_merge_is_idempotent_and_order_independent():
    a = _cbom("repoA", "repo", "a.py", deps=True)
    b = _cbom("capB", "network", "10.0.0.1:443", deps=True)
    c = _cbom("imgC", "image", "usr/lib", name="AES-256-GCM", ref="crypto/aes-256-gcm", deps=True)

    assert _merge(a, a) == _merge(a)                    # merging a part twice adds nothing
    assert _merge(a, b) == _merge(b, a)                 # commutative
    assert _merge(a, b, c) == _merge(c, a, b)           # independent of the order of parts

    m = merge_cboms([copy.deepcopy(a), copy.deepcopy(b)])
    assert _merge(m, m) == _canon(m)                    # idempotent on an already merged one


def test_merge_is_associative_and_flat():
    a = _cbom("repoA", "repo", "a.py", deps=True)
    b = _cbom("capB", "network", "10.0.0.1:443", deps=True)
    c = _cbom("imgC", "image", "usr/lib", name="AES-256-GCM", ref="crypto/aes-256-gcm", deps=True)

    ab = merge_cboms([copy.deepcopy(a), copy.deepcopy(b)])
    bc = merge_cboms([copy.deepcopy(b), copy.deepcopy(c)])
    assert _merge(ab, c) == _merge(a, bc)               # associative

    assert _merge(ab, c) == _merge(a, b, c)             # pairwise over runs == all at once
