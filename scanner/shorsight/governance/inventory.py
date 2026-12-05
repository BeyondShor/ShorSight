"""Read layer over a CBOM dict — the single place governance parses CycloneDX.

Turns the CBOM's `cryptographic-asset` components and `metadata` into plain
dicts the compliance/risk/migration/CAMM modules consume, so none of them needs
to know the CycloneDX shape.
"""
from __future__ import annotations

import re

_SOURCE_RE = re.compile(r"^(.*)\s+\(([^)]+)\)\s*$")
_SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "none": 1, "unknown": 0}


def _slug(text: str) -> str:
    """Mirror cbom.builder._slug so a library name maps to its `lib/...` bom-ref."""
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _worst(a: str, b: str) -> str:
    return a if _SEVERITY_RANK.get(a, 0) >= _SEVERITY_RANK.get(b, 0) else b


def _props(component: dict):
    single, multi = {}, {}
    for p in component.get("properties", []) or []:
        single.setdefault(p["name"], p["value"])
        multi.setdefault(p["name"], []).append(p["value"])
    return single, multi


def _base_name(canonical: str) -> str:
    """Best-effort algorithm name from a canonical when crypto:name is absent."""
    if not canonical:
        return ""
    # RSA-2048 -> RSA, AES-256-GCM -> AES, ECDSA-P256 -> ECDSA; keep SHA-256 etc.
    if canonical.startswith(("SHA-", "SHA3", "ML-", "SLH-")):
        return canonical
    return re.split(r"-\d", canonical, 1)[0]


def crypto_assets(cbom: dict) -> list[dict]:
    """Normalized algorithm/protocol assets from the CBOM."""
    # CVEs per affected library bom-ref (id + severity), so assets can list + link them
    vulns_by_ref: dict[str, list[dict]] = {}
    for v in cbom.get("vulnerabilities", []) or []:
        sev = ((v.get("ratings") or [{}])[0]).get("severity", "unknown")
        for a in v.get("affects", []) or []:
            ref = a.get("ref")
            if ref:
                vulns_by_ref.setdefault(ref, []).append({"id": v.get("id", ""), "severity": sev})

    out = []
    for c in cbom.get("components", []) or []:
        if c.get("type") != "cryptographic-asset":
            continue
        cp = c.get("cryptoProperties", {}) or {}
        # certificate / related-crypto-material are surfaced by their own accessors;
        # compliance/risk/CAMM reason only over algorithm + protocol assets.
        if cp.get("assetType", "algorithm") not in ("algorithm", "protocol"):
            continue
        single, multi = _props(c)
        ap = cp.get("algorithmProperties", {}) or {}
        param = ap.get("parameterSetIdentifier")
        try:
            param_int = int(param) if param is not None else None
        except (TypeError, ValueError):
            param_int = None
        occ = (c.get("evidence", {}) or {}).get("occurrences", []) or []
        libs = multi.get("crypto:library", [])
        cves, cve_sev = [], "unknown"
        for lib in libs:
            for vu in vulns_by_ref.get(f"lib/{_slug(lib)}", []):
                cves.append({"id": vu["id"], "severity": vu["severity"], "library": lib})
                cve_sev = _worst(cve_sev, vu["severity"])
        out.append({
            "canonical": c.get("name", ""),
            "name": single.get("crypto:name") or _base_name(c.get("name", "")),
            "assetType": cp.get("assetType", "algorithm"),
            "primitive": ap.get("primitive", ""),
            "parameterSet": param_int,
            "parameterSetRaw": str(param) if param is not None else "",
            "functions": list(ap.get("cryptoFunctions") or []),
            "hybridComponents": [x for x in single.get("crypto:hybridComponents", "").split(",") if x],
            "mode": ap.get("mode", ""),
            "family": single.get("crypto:family", ""),
            "quantum": single.get("crypto:quantumStatus", "unknown"),
            "classical": single.get("crypto:classicalStatus", "unknown"),
            "oid": cp.get("oid", ""),
            "confidence": single.get("crypto:confidence", "resolved"),
            "cwes": [w for w in single.get("crypto:cwe", "").split(",") if w],
            "rationale": single.get("crypto:rationale", ""),
            "sources": multi.get("crypto:source", []),
            "libraries": libs,
            "cves": cves,
            "cveSeverity": cve_sev,
            "sink": single.get("crypto:sink") == "true",
            "occurrences": [o.get("location", "") for o in occ],
        })
    return out


def certificates(cbom: dict) -> list[dict]:
    """Normalized X.509 certificate assets (assetType=certificate) for the report."""
    out = []
    for c in cbom.get("components", []) or []:
        cp = c.get("cryptoProperties", {}) or {}
        if c.get("type") != "cryptographic-asset" or cp.get("assetType") != "certificate":
            continue
        single, _ = _props(c)
        certp = cp.get("certificateProperties", {}) or {}
        occ = (c.get("evidence", {}) or {}).get("occurrences", []) or []
        # CycloneDX 1.7 references pubkey/signature via relatedCryptographicAssets;
        # fall back to the deprecated 1.6 *Ref fields so older CBOMs still resolve.
        rca = certp.get("relatedCryptographicAssets") or []
        pub_ref = (next((r.get("ref", "") for r in rca if r.get("type") == "publicKey"), "")
                   or certp.get("subjectPublicKeyRef", ""))
        sig_ref = (next((r.get("ref", "") for r in rca if r.get("type") == "algorithm"), "")
                   or certp.get("signatureAlgorithmRef", ""))
        out.append({
            "name": c.get("name", ""),
            "subjectName": certp.get("subjectName", ""),
            "notValidBefore": certp.get("notValidBefore", ""),
            "notValidAfter": certp.get("notValidAfter", ""),
            "signatureAlgorithmName": single.get("crypto:signatureAlgorithmName", ""),
            "subjectPublicKeyRef": pub_ref,
            "signatureAlgorithmRef": sig_ref,
            "expired": single.get("crypto:expired") == "true",
            "serialNumber": single.get("crypto:serialNumber", ""),
            "sources": [p["value"] for p in c.get("properties", []) if p["name"] == "crypto:source"],
            "occurrences": [o.get("location", "") for o in occ],
        })
    return out


def related_material(cbom: dict) -> list[dict]:
    """Normalized related-crypto-material assets (IVs, salts, nonces, keys, …) for the report."""
    out = []
    for c in cbom.get("components", []) or []:
        cp = c.get("cryptoProperties", {}) or {}
        if c.get("type") != "cryptographic-asset" or cp.get("assetType") != "related-crypto-material":
            continue
        single, _ = _props(c)
        occ = (c.get("evidence", {}) or {}).get("occurrences", []) or []
        out.append({
            "type": (cp.get("relatedCryptoMaterialProperties", {}) or {}).get("type", "unknown"),
            "name": c.get("name", ""),
            "confidence": single.get("crypto:confidence", "resolved"),
            "sink": single.get("crypto:sink") == "true",
            "sources": [p["value"] for p in c.get("properties", []) if p["name"] == "crypto:source"],
            "occurrences": [o.get("location", "") for o in occ],
        })
    return out


def sources(cbom: dict) -> list[dict]:
    """Scanned sources (= assets) with their kind, from metadata properties."""
    out = []
    for p in (cbom.get("metadata", {}) or {}).get("properties", []) or []:
        if p.get("name") != "crypto:source":
            continue
        m = _SOURCE_RE.match(p["value"])
        out.append({"label": m.group(1), "kind": m.group(2)} if m
                   else {"label": p["value"], "kind": "source"})
    return out
