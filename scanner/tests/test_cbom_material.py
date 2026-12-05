"""Builder-level tests for related-crypto-material components (no optional deps needed)."""
from shorsight.cbom import build_cbom
from shorsight.cbom.builder import _infer_functions
from shorsight.cbom.validate import validate_cbom
from shorsight.governance import inventory
from shorsight.model import AssetType, Finding, Location


def _material(raw, metadata=None, is_sink=True, src="repo"):
    return Finding(
        raw=raw, asset_type=AssetType.RELATED_MATERIAL, algorithm=None,
        location=Location(file="app.py", line=3, symbol=raw, source=src, source_kind="repo"),
        evidence=f"use of {raw}", is_sink=is_sink, detector="test",
        metadata=metadata or {})


def _build(findings):
    return build_cbom(findings, "t", sources=[{"label": "repo", "kind": "repo"}])


def test_typed_material_becomes_component():
    cbom = _build([_material("iv"), _material("salt"), _material("nonce_value")])
    assert not validate_cbom(cbom)
    mats = {m["type"] for m in inventory.related_material(cbom)}
    assert mats == {"initialization-vector", "salt", "nonce"}


def test_explicit_material_type_from_metadata_wins():
    cbom = _build([_material("k", metadata={"materialType": "private-key"})])
    mats = inventory.related_material(cbom)
    assert [m["type"] for m in mats] == ["private-key"]


def test_untyped_io_sink_is_not_a_material_component():
    """A bare network/IO sink carries no artefact -> stays a sink, not a material component."""
    cbom = _build([_material("socket.send")])
    assert inventory.related_material(cbom) == []
    # but it is still recorded in the sink registry
    sinks = [p for p in cbom["metadata"]["properties"] if p["name"] == "crypto:sink"]
    assert sinks


def test_material_not_counted_as_algorithm_asset():
    cbom = _build([_material("iv")])
    assert inventory.crypto_assets(cbom) == []


def test_infer_functions_from_verbs_and_primitive_defaults():
    assert _infer_functions("cipher.encrypt(x)", "block-cipher") == ["encrypt"]
    assert _infer_functions("priv.sign(m)", "signature") == ["sign"]
    assert _infer_functions("pub.verify(s, m)", "signature") == ["verify"]
    assert _infer_functions("kem.decapsulate(sk, ct)", "kem") == ["decapsulate"]
    # primitive default kicks in when no verb is visible
    assert _infer_functions("hashlib.sha256", "hash") == ["digest"]
    assert _infer_functions("hkdf", "kdf") == ["keyderive"]
    # genuinely ambiguous -> honest "unknown", never a guess
    assert _infer_functions("AES.new(k)", "block-cipher") == ["unknown"]


def test_cryptofunctions_present_on_algorithm_component():
    f = Finding(raw="AES-256-GCM", asset_type=AssetType.ALGORITHM,
                location=Location(file="a.py", line=1, symbol="cipher.encrypt"),
                evidence="cipher.encrypt(...)", detector="test",
                algorithm=_algo())
    cbom = build_cbom([f], "t")
    comp = next(c for c in cbom["components"] if c["name"] == "AES-256-GCM")
    assert comp["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == ["encrypt"]


def _algo():
    from shorsight.model import CryptoAlgorithm
    return CryptoAlgorithm(canonical="AES-256-GCM", name="AES", primitive="ae",
                           parameter_set="256", mode="gcm")
