"""Turn `Finding`s into a CycloneDX 1.7 CBOM document.

Standards mapping:
  * each distinct algorithm  -> one component of type "cryptographic-asset"
    with `cryptoProperties.assetType = algorithm` (or "protocol").
  * each crypto library       -> one component of type "library".
  * occurrences (file:line)   -> component `evidence.occurrences`.

Assessment data that CycloneDX has no native field for (quantum status,
classical status, rationale, CWE, sink association) is attached via namespaced
`properties` (prefix ``crypto:``) so the document stays schema-valid while the
inventory tool can read everything back.
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone

from ..governance.inventory import role_of
from ..model import AssetType, Finding
from .registry import algorithm_family, elliptic_curve

SPEC_VERSION = "1.7"

_PROTOCOL_VERSION = re.compile(r"(\d+\.\d+)")


def _protocol_type(name: str) -> str:
    """Map a protocol asset name onto CycloneDX protocolProperties.type."""
    low = name.lower()
    if any(t in low for t in ("tls", "ssl", "dtls", "quic")):
        return "tls"
    if "ssh" in low:
        return "ssh"
    if "ike" in low:
        return "ike"
    if "ipsec" in low or "esp" in low:
        return "ipsec"
    if "wpa" in low:
        return "wpa"
    if "sstp" in low:
        return "sstp"
    return "other"


def _protocol_props(name: str, cipher_suites) -> dict:
    """protocolProperties for a protocol asset: real type + version (from the name) and
    any negotiated cipher suites a detector attached (instead of the old hardcoded tls)."""
    props: dict = {"type": _protocol_type(name)}
    m = _PROTOCOL_VERSION.search(name)
    if m:
        props["version"] = m.group(1)
    suites = sorted(s for s in cipher_suites if s)
    if suites:
        props["cipherSuites"] = [{"name": s} for s in suites]
    return props


# our internal primitive names already match CycloneDX algorithmProperties.primitive
_VALID_PRIMITIVES = {
    "ae", "block-cipher", "stream-cipher", "hash", "mac", "signature",
    "kem", "key-agree", "kdf", "pke", "drbg", "unknown", "other",
}


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


# related-crypto-material type inference -> CycloneDX relatedCryptoMaterialProperties.type.
# Ordered longest/most-specific first so "private-key" beats bare "key".
_MATERIAL_PATTERNS = [
    ("initialization-vector", ("initializationvector", "initialisation", "_iv", "iv=", " iv", "nonce_iv")),
    ("nonce", ("nonce",)),
    ("salt", ("salt",)),
    ("private-key", ("privatekey", "private_key", "privkey", "priv_key", "secretkey", "secret_key")),
    ("public-key", ("publickey", "public_key", "pubkey", "pub_key")),
    ("shared-secret", ("sharedsecret", "shared_secret", "premaster", "pre_master")),
    ("ciphertext", ("ciphertext", "cipher_text")),
    ("signature", ("signature",)),
    ("digest", ("digest",)),
    ("password", ("password", "passwd", "passphrase")),
    ("token", ("token",)),
    ("seed", ("seed", "entropy")),
    ("key", ("keygen", "genkey", "generatekey", "derivekey", "key")),
]


def _material_type(*texts: str) -> str:
    """Best-effort CycloneDX related-crypto-material `type` from a finding's raw/symbol.

    Randomness sources (urandom/getrandom/RNG) have no material payload of their own, so
    they stay ``unknown`` rather than being mislabelled as a concrete artefact.
    """
    blob = " ".join(t for t in texts if t).lower()
    for mtype, needles in _MATERIAL_PATTERNS:
        if any(n in blob for n in needles):
            return mtype
    return "unknown"


def _prop(name: str, value) -> dict:
    return {"name": name, "value": str(value)}


# Evidence grade, weakest -> strongest. Surfaced as `crypto:confidence` so the
# UI/governance can treat low-confidence (string-only) findings cautiously.
_CONFIDENCE_ORDER = {"name-only": 0, "resolved": 1, "literal": 2}


def _max_confidence(a: str, b: str) -> str:
    return a if _CONFIDENCE_ORDER.get(a, 1) >= _CONFIDENCE_ORDER.get(b, 1) else b


# our ecosystem ids -> Package-URL types (purl-spec). Three differ from the internal id:
# Go is `golang`, Packagist is `composer`, and Maven splits group/artifact with a slash.
_PURL_TYPE = {"pypi": "pypi", "npm": "npm", "go": "golang", "maven": "maven",
              "cargo": "cargo", "nuget": "nuget", "packagist": "composer",
              "conan": "conan"}


def _purl(ecosystem: str, package: str, version) -> str:
    """A spec-conformant Package URL, or "" when the ecosystem has no purl type
    (C/C++ system libraries are identified by CPE, not by a package manager)."""
    ptype = _PURL_TYPE.get(ecosystem)
    if not ptype or not package:
        return ""
    name = package.replace(":", "/", 1) if ptype == "maven" else package
    return f"pkg:{ptype}/{name}" + (f"@{version}" if version else "")


def _apply_lib_meta(comp: dict, la) -> None:
    """Attach version + Package URL (purl) + dependency metadata to a library component."""
    if la is None:
        return
    if getattr(la, "version", None):
        comp["version"] = la.version
    package = getattr(la, "package", "")
    ecosystem = getattr(la, "ecosystem", "") or ""
    purl = _purl(ecosystem, package, getattr(la, "version", None))
    if purl:
        comp["purl"] = purl
    props = comp.setdefault("properties", [])
    props.append(_prop("crypto:dependencyScope", "direct" if getattr(la, "direct", True) else "transitive"))
    props.append(_prop("crypto:versionPrecision", "exact" if getattr(la, "version_precise", False) else "unpinned"))
    affected = getattr(la, "affected", "unknown")
    if affected:
        props.append(_prop("crypto:cveStatus", affected))


# CycloneDX cryptoFunctions enum, inferred from the call verbs seen at a symbol/evidence.
# Ordered so specific verbs (decapsulate) are tried before their substrings (encapsulate/decrypt).
_FUNCTION_VERBS = [
    ("decapsulate", ("decapsulate", "decaps", "dec_key")),
    ("encapsulate", ("encapsulate", "encaps")),
    ("decrypt", ("decrypt", "unseal", "open_", ".open", "decipher")),
    ("encrypt", ("encrypt", "seal", "encipher", "aead_encrypt")),
    ("sign", ("sign", "signer", "signature.new", "generate_signature")),
    ("verify", ("verify", "verifier", "checksign")),
    ("keyderive", ("derive", "hkdf", "pbkdf", "kdf", "expand", "extract")),
    ("keygen", ("keygen", "generate_key", "generate_private_key", "generatekey",
                "genkey", "newkeys", "generate_parameters", "generate(")),
    ("digest", ("digest", "hexdigest", "update", "hash(")),
    ("tag", ("mac", "authenticate", "finalize_tag")),
]
# when no explicit verb is found, the primitive implies a single unambiguous function
_PRIMITIVE_DEFAULT = {"hash": "digest", "mac": "tag", "kdf": "keyderive"}
# names that state the use without a verb: signature schemes (``sha256WithRSAEncryption`` is
# one, despite its name) and RSA encryption paddings. "rsaEncryption" is only the key's OID.
_SIGNATURE_NAME = re.compile(
    r"\w*with_?rsa_?(?:encryption)?\b|\brsa(?:-sha2-\d+|ssa\w*|[_-]?pss\w*)|\bssh-rsa\b"
    r"|\b[rp]s(?:256|384|512)\b")
_ENCRYPTION_NAME = re.compile(r"\boaep|rsa[_-]?oaep|\brsaes|\brsa1_5\b|/pkcs1padding")
_NO_VERB = re.compile(r"\brsaencryption\b|\b(?:un|as|de)?sign(?:ed|al|al\w+)?\s*int\b|\bassign\w*"
                      r"|\bdesign\w*|\bsignal\w*")


def _usage_primitive(algo, primitive: str, usage: dict) -> str:
    """RSA and the neutral curve assets (EC-P256, …) name a key type, not the scheme, so the
    KB files them under encryption / key agreement. When every source shows the key signing
    or verifying and nothing else, it is a signature key."""
    if primitive == "signature" or algo.name not in ("RSA", "EC"):
        return primitive
    roles = {role_of(algo.name, primitive, functions) for functions in usage.values()}
    return "signature" if roles == {"signature"} else primitive


def _infer_functions(blob: str, primitive: str) -> list[str]:
    """Best-effort CycloneDX cryptoFunctions from the observed call sites; ``["unknown"]``
    when the source doesn't make the operation clear (never guess sign vs. verify)."""
    text = blob.lower()
    found = []
    if _ENCRYPTION_NAME.search(text):
        found.append("encrypt")
    text, signs = _SIGNATURE_NAME.subn(" ", text)
    if signs:
        found.append("sign")
    text = _NO_VERB.sub(" ", text)
    for func, needles in _FUNCTION_VERBS:
        if any(n in text for n in needles) and func not in found:
            found.append(func)
    if found:
        return sorted(found)
    default = _PRIMITIVE_DEFAULT.get(primitive)
    return [default] if default else ["unknown"]


def _part_of(metadata: dict) -> list[str]:
    """The protocol asset(s) a finding belongs to (``metadata["partOf"]``), as a list.

    Detectors that observe a protocol *and* the algorithms it negotiated in the same
    exchange (a TLS ServerHello, an SSH KEXINIT) tag the algorithm findings with the
    protocol's canonical name, so the builder can emit the `dependsOn` edge. Accepts a
    single string or a list.
    """
    value = (metadata or {}).get("partOf")
    if not value:
        return []
    return [value] if isinstance(value, str) else [v for v in value if v]


def _build_dependencies(component_refs: set, target_ref: str,
                        algos: dict, protocol_members: dict) -> list[dict]:
    """The CycloneDX `dependencies` graph over the components just emitted.

    Three kinds of edge, all derived from data the aggregation already holds:

      * ``lib/x --provides--> crypto/y`` — the library implements the algorithm (this is
        exactly what CycloneDX's `provides` is specified for: "a cryptographic library
        which implements a cryptographic algorithm").
      * ``crypto/<protocol> --dependsOn--> crypto/<algorithm>`` — the protocol negotiated
        the algorithm (from the `partOf` metadata a detector attached).
      * ``target/<name> --dependsOn--> lib/*`` — the scanned application uses the library.
        The target is `metadata.component`, i.e. the root of the graph.

    Only edges between refs that actually exist are emitted, so the graph never dangles.
    Every component gets a node: an *empty* node means "no dependencies" while a *missing*
    node means "dependencies unknown" — the spec relies on that distinction, and so does
    the honesty rule this tool follows elsewhere.
    """
    edges: dict[str, dict[str, set]] = {}

    def node(ref: str) -> dict:
        return edges.setdefault(ref, {"dependsOn": set(), "provides": set()})

    for canonical, agg in algos.items():
        algo_ref = f"crypto/{_slug(canonical)}"
        if algo_ref not in component_refs:
            continue
        for lib in agg["libraries"]:
            lib_ref = f"lib/{_slug(lib)}"
            if lib_ref in component_refs:
                node(lib_ref)["provides"].add(algo_ref)

    for parent, members in protocol_members.items():
        parent_ref = f"crypto/{_slug(parent)}"
        if parent_ref not in component_refs:
            continue
        for member in members:
            member_ref = f"crypto/{_slug(member)}"
            if member_ref in component_refs and member_ref != parent_ref:
                node(parent_ref)["dependsOn"].add(member_ref)

    lib_refs = sorted(r for r in component_refs if r.startswith("lib/"))
    if target_ref and lib_refs:
        node(target_ref)["dependsOn"].update(lib_refs)

    out = []
    for ref in sorted(component_refs | ({target_ref} if target_ref else set())):
        e = edges.get(ref) or {"dependsOn": set(), "provides": set()}
        entry: dict = {"ref": ref}
        if e["dependsOn"]:
            entry["dependsOn"] = sorted(e["dependsOn"])
        if e["provides"]:
            entry["provides"] = sorted(e["provides"])
        out.append(entry)
    return out


def _occurrence(f: Finding, src: str) -> tuple:
    """A CycloneDX evidence.occurrence dict plus a dedupe key, from a finding."""
    loc = f"{src}::{f.location.file}" if src else f.location.file
    occ = {"location": loc}
    if f.location.line:
        occ["line"] = f.location.line
    ctx = f.location.snippet or f.evidence
    if ctx:
        occ["additionalContext"] = ctx[:200]
    if f.location.symbol:
        occ["symbol"] = f.location.symbol
    return (src, f.location.file, f.location.line), occ


def _collect_material(materials: dict, f: Finding, src: str, mtype: str) -> None:
    agg = materials.setdefault(mtype, {
        "type": mtype, "occurrences": {}, "sources": set(),
        "is_sink": False, "confidence": "name-only",
    })
    if src:
        agg["sources"].add(src)
    agg["is_sink"] = agg["is_sink"] or f.is_sink
    agg["confidence"] = _max_confidence(agg["confidence"], f.confidence_level or "resolved")
    key, occ = _occurrence(f, src)
    agg["occurrences"].setdefault(key, occ)


def _collect_certificate(certs: dict, f: Finding, src: str) -> None:
    m = f.metadata or {}
    key = (m.get("serialNumber", ""), m.get("subjectName", "") or f.raw)
    agg = certs.setdefault(key, {"meta": m, "name": f.raw, "occurrences": {}, "sources": set()})
    if src:
        agg["sources"].add(src)
    okey, occ = _occurrence(f, src)
    agg["occurrences"].setdefault(okey, occ)


def build_cbom(findings: list[Finding], target_name: str,
               tool_version: str = "0.1.0", assessment=None, sources=None,
               kb_revision: str | None = None) -> dict:
    if kb_revision is None:
        from ..knowledge.base import default_knowledge_base
        kb_revision = default_knowledge_base().revision
    # ---- aggregate ----------------------------------------------------
    algos: dict[str, dict] = {}   # canonical -> aggregate
    libraries: dict[str, tuple] = {}  # name -> (files, sources)
    materials: dict[str, dict] = {}   # material type -> aggregate
    certs: dict[tuple, dict] = {}     # (serial, subject) -> aggregate
    sinks: list[dict] = []
    protocol_members: dict[str, set] = {}   # protocol canonical -> algorithm canonicals
    sources_seen: dict[str, str] = {}   # source label -> kind (provenance registry)
    for s in sources or []:             # include scanned sources even with 0 findings
        sources_seen.setdefault(s["label"], s.get("kind", "local"))

    for f in findings:
        src = f.location.source
        if src and src not in sources_seen:
            sources_seen[src] = f.location.source_kind or "local"
        if f.asset_type == AssetType.CERTIFICATE:
            _collect_certificate(certs, f, src)
        elif f.asset_type == AssetType.RELATED_MATERIAL and f.algorithm is None:
            # Only findings that name an actual artefact (IV/salt/nonce/key/…) become a
            # related-crypto-material component. Bare network/IO sinks carry no material
            # payload, so they stay purely in the sink registry (as before) — no noise.
            mtype = (f.metadata or {}).get("materialType") or \
                _material_type(f.raw, f.location.symbol, f.evidence)
            if mtype != "unknown":
                _collect_material(materials, f, src, mtype)
            if f.is_sink:               # keep the sink registry (network-reachability view) intact
                sinks.append({"symbol": f.location.symbol or f.raw, "library": f.library or "",
                              "location": f.location.file, "line": f.location.line, "source": src})
        elif f.algorithm is not None:
            agg = algos.setdefault(f.algorithm.canonical, {
                "algo": f.algorithm,
                "asset_type": f.asset_type,
                "occurrences": {},      # (source,file,line) -> occurrence dict
                "libraries": set(),
                "sources": set(),
                "is_sink": False,
                "confidence": "name-only",   # max evidence grade across occurrences
                "op_blob": {},               # (source, file) -> symbols/evidence, to infer functions
                "functions": {},             # (source, file) -> functions a detector knows
                "non_security": True,        # until one occurrence is security relevant
                "cipher_suites": set(),      # negotiated suites (protocol assets)
            })
            meta = f.metadata or {}
            where = (src, f.location.file)
            if meta.get("functions"):
                agg["functions"].setdefault(where, set()).update(meta["functions"])
            else:
                agg["op_blob"].setdefault(where, []).append(
                    f"{f.location.symbol} {f.evidence} {f.raw}")
            agg["non_security"] = agg["non_security"] and bool(meta.get("nonSecurity"))
            for cs in meta.get("cipherSuites", []) or []:
                agg["cipher_suites"].add(cs)
            # the protocol this algorithm was negotiated under -> a dependsOn edge later
            for parent in _part_of(f.metadata):
                protocol_members.setdefault(parent, set()).add(f.algorithm.canonical)
            if f.library:
                agg["libraries"].add(f.library)
            if src:
                agg["sources"].add(src)
            agg["is_sink"] = agg["is_sink"] or f.is_sink
            # asset-level evidence grade = strongest grade across its occurrences.
            # (kept at the component, not the occurrence, so the CBOM stays
            # CycloneDX-schema-valid — occurrence objects have a fixed field set.)
            agg["confidence"] = _max_confidence(
                agg["confidence"], f.confidence_level or "resolved")
            key = (src, f.location.file, f.location.line)
            if key not in agg["occurrences"]:
                # prefix the location with the source so each occurrence is traceable
                loc = f"{src}::{f.location.file}" if src else f.location.file
                occ = {"location": loc}
                if f.location.line:
                    occ["line"] = f.location.line
                ctx = f.location.snippet or f.evidence
                if ctx:
                    occ["additionalContext"] = ctx[:200]
                if f.location.symbol:
                    occ["symbol"] = f.location.symbol
                agg["occurrences"][key] = occ
        elif f.asset_type == AssetType.LIBRARY and f.library:
            files, lib_sources = libraries.setdefault(f.library, (set(), set()))
            files.add(f.location.file)
            if src:
                lib_sources.add(src)
        elif f.is_sink:
            sinks.append({
                "symbol": f.location.symbol or f.raw,
                "library": f.library or "",
                "location": f.location.file,
                "line": f.location.line,
                "source": src,
            })

    components: list[dict] = []

    # ---- algorithm / protocol components ------------------------------
    for canonical, agg in sorted(algos.items()):
        algo = agg["algo"]
        primitive = algo.primitive if algo.primitive in _VALID_PRIMITIVES else "other"
        # the knowledge base decides too: a detector may report the bare "TLS" of an import as an
        # algorithm, and "protocol" is no valid CycloneDX primitive
        asset_type = ("protocol" if agg["asset_type"] == AssetType.PROTOCOL
                      or algo.primitive == "protocol" else "algorithm")

        crypto_props: dict = {"assetType": asset_type}
        usage: dict[str, list] = {}           # source -> functions observed there
        if asset_type == "algorithm":
            # operation(s) this asset performs — filled from the source when clear, else "unknown"
            # file by file: a file that does not show what the key is for stays "unknown", even
            # if another one signs with it, so that a signature role is never just assumed
            for where in sorted({*agg["op_blob"], *agg["functions"]}):
                known = agg["functions"].get(where, set())
                blob = " ".join(agg["op_blob"].get(where, []))
                inferred = set(_infer_functions(blob, primitive) if blob else ())
                seen = known | inferred - ({"unknown"} if known else set())
                usage[where[0]] = sorted({*usage.get(where[0], []), *seen})
            functions = sorted({x for fs in usage.values() for x in fs} - {"unknown"}) or ["unknown"]
            primitive = _usage_primitive(algo, primitive, usage)
            algo_props = {"primitive": primitive}
            # CycloneDX 1.7 registry identifiers — emitted only when the canonical maps
            # exactly onto the published algorithm-family / elliptic-curve vocabularies.
            fam = algorithm_family(algo)
            if fam:
                algo_props["algorithmFamily"] = fam
            if algo.parameter_set:
                algo_props["parameterSetIdentifier"] = str(algo.parameter_set)
            curve = elliptic_curve(algo)
            if curve:
                algo_props["ellipticCurve"] = curve
            if algo.mode:
                algo_props["mode"] = algo.mode
            if algo.nist_quantum_level is not None:
                algo_props["nistQuantumSecurityLevel"] = algo.nist_quantum_level
            algo_props["cryptoFunctions"] = functions
            crypto_props["algorithmProperties"] = algo_props
        else:
            crypto_props["protocolProperties"] = _protocol_props(
                canonical or algo.name, agg["cipher_suites"])
        if algo.oid:
            crypto_props["oid"] = algo.oid

        props = [
            _prop("crypto:quantumStatus", algo.quantum.value),
            _prop("crypto:classicalStatus", algo.classical.value),
            _prop("crypto:family", algo.family),
            _prop("crypto:name", algo.name),
            _prop("crypto:confidence", agg["confidence"]),
        ]
        if algo.components:
            props.append(_prop("crypto:hybridComponents", ",".join(algo.components)))
        if algo.rationale:
            props.append(_prop("crypto:rationale", algo.rationale))
        if algo.cwe:
            props.append(_prop("crypto:cwe", ",".join(algo.cwe)))
            if assessment:
                for cwe_id in algo.cwe:
                    detail = assessment.cwe_details.get(cwe_id)
                    if detail and detail.name:
                        props.append(_prop("crypto:weakness", f"{cwe_id}: {detail.name}"))
        for lib in sorted(agg["libraries"]):
            props.append(_prop("crypto:library", lib))
        for src in sorted(agg["sources"]):
            props.append(_prop("crypto:source", src))
        if algo.name in ("RSA", "EC"):
            # signing or encryption? That can differ per source and decides the deadline
            for src, functions in usage.items():
                if src and functions != ["unknown"]:
                    props.append(_prop("crypto:usage", json.dumps(
                        {"source": src, "functions": functions}, ensure_ascii=False)))
        if agg["non_security"]:
            props.append(_prop("crypto:nonSecurityUse", "true"))
        if agg["is_sink"]:
            props.append(_prop("crypto:sink", "true"))

        component = {
            "type": "cryptographic-asset",
            "bom-ref": f"crypto/{_slug(canonical)}",
            "name": canonical,
            "cryptoProperties": crypto_props,
            "evidence": {"occurrences": list(agg["occurrences"].values())},
            "properties": props,
        }
        components.append(component)

    # ---- library components -------------------------------------------
    lib_meta = {la.library: la for la in getattr(assessment, "libraries", [])}
    for lib, (files, lib_sources) in sorted(libraries.items()):
        comp = {
            "type": "library",
            "bom-ref": f"lib/{_slug(lib)}",
            "name": lib,
            "evidence": {"occurrences": [{"location": fp} for fp in sorted(files)]},
        }
        if lib_sources:
            comp["properties"] = [_prop("crypto:source", s) for s in sorted(lib_sources)]
        _apply_lib_meta(comp, lib_meta.get(lib))
        components.append(comp)

    # ensure every CVE-bearing library has a component so `affects` refs resolve
    existing_refs = {c["bom-ref"] for c in components}
    for la in getattr(assessment, "libraries", []):
        ref = f"lib/{_slug(la.library)}"
        if la.cves and ref not in existing_refs:
            existing_refs.add(ref)
            comp = {"type": "library", "bom-ref": ref, "name": la.library}
            _apply_lib_meta(comp, la)
            components.append(comp)

    # ---- certificate components ---------------------------------------
    for i, ((serial, subject), agg) in enumerate(sorted(
            certs.items(), key=lambda kv: (kv[0][1], kv[0][0]))):
        m = agg["meta"]
        cert_props: dict = {"certificateFormat": "X.509"}
        if m.get("subjectName"):
            cert_props["subjectName"] = m["subjectName"]
        if m.get("notValidBefore"):
            cert_props["notValidBefore"] = m["notValidBefore"]
        if m.get("notValidAfter"):
            cert_props["notValidAfter"] = m["notValidAfter"]
        # CycloneDX 1.7: the certificate references its public-key + signature algorithms
        # via relatedCryptographicAssets (the 1.6 subjectPublicKeyRef/signatureAlgorithmRef
        # fields are deprecated).
        related = []
        if m.get("subjectPublicKeyAlgorithm"):
            related.append({"type": "publicKey",
                            "ref": f"crypto/{_slug(m['subjectPublicKeyAlgorithm'])}"})
        if m.get("signatureAlgorithm"):
            related.append({"type": "algorithm",
                            "ref": f"crypto/{_slug(m['signatureAlgorithm'])}"})
        if related:
            cert_props["relatedCryptographicAssets"] = related
        props = [_prop("crypto:confidence", "literal")]
        if m.get("expired"):
            props.append(_prop("crypto:expired", "true"))
        if m.get("serialNumber"):
            props.append(_prop("crypto:serialNumber", m["serialNumber"]))
        if m.get("signatureAlgorithmName"):
            props.append(_prop("crypto:signatureAlgorithmName", m["signatureAlgorithmName"]))
        for s in sorted(agg["sources"]):
            props.append(_prop("crypto:source", s))
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"cert/{_slug(subject or 'x509')}-{serial or i}",
            "name": agg["name"] or subject or "X.509 certificate",
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": cert_props},
            "evidence": {"occurrences": list(agg["occurrences"].values())},
            "properties": props,
        })

    # ---- related-crypto-material components ----------------------------
    for mtype, agg in sorted(materials.items()):
        props = [_prop("crypto:confidence", agg["confidence"])]
        for s in sorted(agg["sources"]):
            props.append(_prop("crypto:source", s))
        if agg["is_sink"]:
            props.append(_prop("crypto:sink", "true"))
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"material/{mtype}",
            "name": mtype,
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {"type": mtype},
            },
            "evidence": {"occurrences": list(agg["occurrences"].values())},
            "properties": props,
        })

    # ---- vulnerabilities (CVEs) ---------------------------------------
    vulnerabilities = _build_vulnerabilities(assessment) if assessment else []

    # ---- assemble document --------------------------------------------
    metadata_props = [_prop("crypto:sinkCount", len(sinks))]
    if kb_revision:
        # which knowledge-base state rated this inventory: two CBOMs made with the same tool
        # version can still differ after a data-only update (new BSI note, weakened scheme)
        metadata_props.append(_prop("crypto:knowledgeBaseRevision", kb_revision))
    for label, kind in sorted(sources_seen.items()):
        metadata_props.append(_prop("crypto:source", f"{label} ({kind})"))
    # provenance registry: for open-source repos, occurrence locations can deep-link
    # to the exact file/line on the web host. Keyed by the occurrence source label.
    for s in sources or []:
        if s.get("web_url"):
            metadata_props.append(_prop("crypto:provenance", json.dumps({
                "label": s["label"], "webUrl": s["web_url"], "host": s.get("host", "other"),
                "commit": s.get("commit", ""), "pathPrefix": s.get("path_prefix", ""),
            }, ensure_ascii=False)))
    for s in sources or []:             # what the scan could not read, so "nothing" is not "clean"
        if s.get("coverage"):
            metadata_props.append(_prop("crypto:coverage", json.dumps(
                {"source": s["label"], **s["coverage"]}, ensure_ascii=False)))
    for s in sinks:
        # structured per-sink info (JSON in the property value, schema stays valid)
        metadata_props.append(_prop("crypto:sink", json.dumps({
            "symbol": s["symbol"], "library": s["library"], "source": s.get("source", ""),
            "location": s["location"], "line": s["line"],
        }, ensure_ascii=False)))

    target_ref = f"target/{_slug(target_name)}"
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "shorsight",
                    "version": tool_version,
                }]
            },
            "component": {
                "type": "application",
                "bom-ref": target_ref,
                "name": target_name,
            },
            "properties": metadata_props,
        },
        "components": components,
    }
    if components:
        # the relationship graph (library provides algorithm, protocol uses algorithm,
        # target uses library) — rooted at metadata.component, per the CycloneDX convention
        doc["dependencies"] = _build_dependencies(
            {c["bom-ref"] for c in components}, target_ref, algos, protocol_members)
    if vulnerabilities:
        doc["vulnerabilities"] = vulnerabilities
    return doc


def _build_vulnerabilities(assessment) -> list[dict]:
    """Aggregate per-library CVEs into CycloneDX `vulnerabilities` entries."""
    merged: dict[str, dict] = {}
    for la in assessment.libraries:
        ref = f"lib/{_slug(la.library)}"
        for cve in la.cves:
            entry = merged.get(cve.id)
            if entry is None:
                ratings = []
                if cve.severity != "unknown" or cve.score is not None:
                    rating = {"source": {"name": cve.source}, "severity": cve.severity}
                    if cve.score is not None:
                        rating["score"] = cve.score
                    if cve.vector:
                        rating["method"] = ("CVSSv31" if "3.1" in cve.vector
                                             else "CVSSv3" if "3.0" in cve.vector else "other")
                        rating["vector"] = cve.vector
                    ratings.append(rating)
                entry = {
                    "bom-ref": f"vuln/{cve.id}",
                    "id": cve.id,
                    "source": {"name": cve.source, "url": cve.url},
                    "description": cve.description,
                    "affects": [],
                }
                if ratings:
                    entry["ratings"] = ratings
                cwe_nums = [int(c.split("-")[-1]) for c in cve.cwes
                            if c.split("-")[-1].isdigit()]
                if cwe_nums:
                    entry["cwes"] = cwe_nums
                # CVE was returned by OSV for an *exact* (lockfile) version ->
                # the resolved version is genuinely affected; otherwise it's triage.
                entry["analysis"] = {
                    "state": "exploitable" if getattr(la, "version_precise", False) else "in_triage",
                    "detail": (f"{la.package} {la.version} is within the affected range"
                               if getattr(la, "version_precise", False)
                               else f"{la.package} version not pinned (no lockfile); affected status unconfirmed"),
                }
                merged[cve.id] = entry
            if not any(a.get("ref") == ref for a in entry["affects"]):
                entry["affects"].append({"ref": ref})
    return list(merged.values())
