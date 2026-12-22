"""Enumerate a live TLS endpoint's configuration into inventory findings.

Three paths, mirroring the rest of ShorSight's "structured tool if present, robust
fallback otherwise" pattern:

  * **testssl.sh** (``--jsonfile``) — the authoritative external oracle: an exhaustive
    per-version cipher list plus certificate details, each already rated. When it is
    installed we ingest its JSON.
  * **nmap NSE** (``--script ssl-enum-ciphers,ssl-cert``) — the middle tier: nmap is
    already a dependency of the discovery stage, and its ``ssl-enum-ciphers`` script
    enumerates *every* accepted suite per protocol version (plus the negotiated group
    in ``kex_info`` and the served certificate as PEM). That is the full offered-suite
    matrix the built-in probe cannot obtain, without requiring testssl.sh.
  * **built-in probe** — a dependency-free ``ssl``/``socket`` fallback that pins each TLS
    protocol version in turn to learn the *version-support matrix* (the key "does this
    server still allow TLS 1.0?" signal), the negotiated cipher per version, and the
    **served certificate** (fed through the same X.509 parser as certs at rest).

Everything is emitted as ``source_kind="endpoint"`` findings — the deployed reality of
a service, complementing what source code and captured traffic show.
"""
from __future__ import annotations

import json
import socket
import ssl
import warnings
import xml.etree.ElementTree as ET

from ..detectors import params
from ..knowledge.base import KnowledgeBase
from ..model import AssetType, Finding, Location
from . import pcap
from . import starttls as starttls_mod

# ssl.TLSVersion -> the wire code pcap._protocol_algo already knows how to assess
_VERSIONS = [
    ("SSLv3", 0x0300, getattr(ssl.TLSVersion, "SSLv3", None)),
    ("TLSv1", 0x0301, ssl.TLSVersion.TLSv1),
    ("TLSv1.1", 0x0302, ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", 0x0303, ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", 0x0304, ssl.TLSVersion.TLSv1_3),
]
_VERSION_CODE = {name: code for name, code, _ in _VERSIONS}
# nmap's ssl-enum-ciphers spells TLS 1.0 "TLSv1.0"; Python's ssl module says "TLSv1"
_VERSION_ALIASES = {"TLSv1.0": "TLSv1"}


def _cipher_algos(name: str, kb: KnowledgeBase) -> list:
    """An OpenSSL/IANA cipher-suite name -> assessed algorithms (via the algorithm DB).

    e.g. ``ECDHE-RSA-AES128-GCM-SHA256`` -> ECDH, RSA, AES-128-GCM, SHA-256."""
    out, seen = [], set()

    def keep(algo) -> bool:
        # the suite *name* often embeds the protocol ("TLS_AES_128_GCM_SHA256"); that is
        # not a cipher component, so drop protocol-family matches here.
        return (algo.family != "protocol" and algo.primitive != "protocol"
                and algo.canonical not in seen)

    for tok in name.replace("_", "-").split("-"):
        # in a TLS suite name an unqualified "SHA" is the SHA-1 HMAC (RFC 5246 §A.5) —
        # e.g. ECDHE-RSA-AES256-SHA. The rule is deliberately confined to suite names:
        # aliasing bare "sha" in the knowledge base would mis-resolve source-code
        # mentions of "sha" to SHA-1.
        for algo in ([kb.by_canonical("SHA-1")] if tok.upper() == "SHA"
                     else pcap._token_algos(tok, kb)):
            if algo is not None and keep(algo):
                seen.add(algo.canonical)
                out.append(algo)
    for algo in kb.matches_in_name(name):    # catch joined tokens the split missed
        if keep(algo):
            seen.add(algo.canonical)
            out.append(algo)
    if "encrypt" in params.rsa_use(name) and "RSA" not in seen:
        out.append(kb.by_canonical("RSA"))      # AES128-SHA: RSA key transport goes unnamed
    return _fix_3des(out, name, kb)


def _group_algos(token: str, kb: KnowledgeBase) -> list:
    """A key-exchange group name (``prime256v1``, ``X25519``, ``X25519MLKEM768``) -> its
    algorithm. A bare curve here is a key-agreement group, never a signature (ECDSA)."""
    low = token.lower()
    if low in params._CURVES:
        ec = params.build_ec(low, primitive="key-agree", name="EC")
        return [kb.by_canonical(ec.canonical) or ec]
    return [a for a in kb.matches_in_name(token)
            if a.family != "protocol" and a.name not in ("ECDSA", "SHA-1")]


def _fix_3des(algos: list, name: str, kb: KnowledgeBase) -> list:
    """OpenSSL spells Triple-DES ``CBC3`` (``DES-CBC3-SHA``, ``EDH-RSA-DES-CBC3-SHA``);
    substring matching then reports the *single*-DES asset — a different algorithm with a
    different verdict. Rewrite it to 3DES."""
    low = name.lower()
    if "cbc3" not in low and "3des" not in low:
        return algos
    triple = kb.by_canonical("3DES")
    out = [a for a in algos if a.canonical != "DES"]
    if triple is not None and not any(a.canonical == "3DES" for a in out):
        out.append(triple)
    return out


def _loc(endpoint: str, symbol: str = "") -> Location:
    return Location(file=endpoint, line=0, symbol=str(symbol)[:80], source=endpoint,
                    source_kind="endpoint")


def _protocol_finding(name: str, endpoint: str, offered: bool = True) -> Finding | None:
    code = _VERSION_CODE.get(name)
    algo = pcap._protocol_algo(code) if code else None
    if not algo:
        return None
    verb = "offered" if offered else "seen"
    return Finding(
        raw=algo.canonical, asset_type=AssetType.PROTOCOL, algorithm=algo,
        location=_loc(endpoint, algo.canonical),
        evidence=f"{algo.canonical} {verb} by {endpoint}", detector="tls-endpoint",
        confidence=0.95, confidence_level="literal")


# ----------------------------------------------------------------------------- #
# built-in ssl/socket probe (fallback, no external tool)
# ----------------------------------------------------------------------------- #
def probe_tls(host: str, port: int, kb: KnowledgeBase, timeout: float = 6.0,
              starttls: str = "") -> list[Finding]:
    """Enumerate TLS version support + negotiated cipher + served cert, in pure Python.

    With ``starttls`` ("smtp", "imap", …) each connection first upgrades the plaintext
    service; a service that does not offer the upgrade yields one cleartext finding."""
    endpoint = f"{host}:{port}"
    findings: list[Finding] = []
    by_algo: dict[str, Finding] = {}
    cert_der: bytes | None = None
    if starttls:
        refused = _starttls_refused(host, port, starttls, timeout, endpoint)
        if refused is not None:
            return refused

    for name, _code, ver in _VERSIONS:
        if ver is None:                          # this OpenSSL build lacks the version
            continue
        result = _handshake(host, port, ver, timeout, starttls)
        if result is None:
            continue
        _proto, cipher_name, der = result
        pf = _protocol_finding(name, endpoint)
        if pf:
            findings.append(pf)
        parent = pf.algorithm.canonical if pf else None
        for algo in _cipher_algos(cipher_name, kb):
            prior = by_algo.get(algo.canonical)
            meta = pcap.suite_meta(algo, cipher_name, parent)
            if prior is not None:
                # already offered under an earlier version — record this one too, so the
                # protocol -> algorithm edges stay complete instead of naming only the first
                pcap._merge_meta(prior.metadata, meta)
                continue
            f = Finding(
                raw=cipher_name, asset_type=AssetType.ALGORITHM, algorithm=algo,
                location=_loc(endpoint, cipher_name),
                evidence=f"TLS cipher '{algo.canonical}' from suite {cipher_name} ({name})",
                detector="tls-endpoint", confidence=0.9, confidence_level="literal",
                metadata=meta)
            by_algo[algo.canonical] = f
            findings.append(f)
        if der and cert_der is None:
            cert_der = der

    if cert_der:
        findings.extend(_cert_findings(cert_der, endpoint, kb))
    return findings


def _starttls_refused(host: str, port: int, proto: str, timeout: float,
                      endpoint: str) -> list[Finding] | None:
    """[] if unreachable, [cleartext finding] if the upgrade is not offered, None if it is."""
    try:
        starttls_mod.connect(host, port, timeout, proto).close()
    except starttls_mod.NotOffered as e:
        algo = pcap._cleartext_algo(starttls_mod.label(proto))
        return [Finding(
            raw=algo.canonical, asset_type=AssetType.PROTOCOL, algorithm=algo,
            location=_loc(endpoint, algo.canonical),
            evidence=f"{starttls_mod.label(proto)} on {endpoint} offers no upgrade to TLS ({e})",
            detector="tls-endpoint", confidence=0.95, confidence_level="literal")]
    except OSError:
        return []
    return None


def _handshake(host: str, port: int, version, timeout: float, starttls: str = ""
               ) -> tuple[str, str, bytes | None] | None:
    """Try a handshake pinned to one TLS version. Returns (version, cipher, DER cert)
    on success, or None if the server refused that version / didn't answer."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        # pinning a legacy version is intentional (that IS what we're testing for), so
        # silence Python's "TLSv1 is deprecated" notice rather than leak it to callers.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = version
            ctx.maximum_version = version
    except (ValueError, OSError):                # version unsupported by this build
        return None
    try:                                         # allow legacy/weak suites to negotiate
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    try:
        sni = host if _sni_ok(host) else None
        with starttls_mod.connect(host, port, timeout, starttls) as sock, \
                ctx.wrap_socket(sock, server_hostname=sni) as ss:
                cipher = ss.cipher()
                der = ss.getpeercert(binary_form=True)
                return ss.version() or "", (cipher[0] if cipher else ""), der
    except (TimeoutError, ssl.SSLError, OSError, starttls_mod.NotOffered):
        return None


def _sni_ok(host: str) -> bool:
    """SNI only accepts hostnames, not IP literals."""
    try:
        socket.inet_aton(host)
        return False
    except OSError:
        return ":" not in host          # bare IPv6 -> no SNI


def _cert_findings(der: bytes, endpoint: str, kb: KnowledgeBase) -> list[Finding]:
    """Feed the served certificate through the same X.509 parser used for certs at rest."""
    try:
        from ..detectors.certs import scan_certificate
    except ImportError:
        return []
    out = scan_certificate(endpoint, kb, der)
    for f in out:                                # retag: it came off the wire, not a file
        f.location.source = endpoint
        f.location.source_kind = "endpoint"
        f.detector = "tls-endpoint-cert"
    return out


# ----------------------------------------------------------------------------- #
# nmap NSE adapter (middle tier: full offered-suite matrix without testssl.sh)
# ----------------------------------------------------------------------------- #
def _nmap_ports(root: ET.Element):
    """Yield (label, port_element) for every open TCP port in an nmap XML document."""
    for host in root.iter("host"):
        addr = next((a.get("addr", "") for a in host.findall("address")
                     if a.get("addrtype") in ("ipv4", "ipv6")), "")
        for port in host.iter("port"):
            state = port.find("state")
            if state is not None and state.get("state") != "open":
                continue
            yield f"{addr}:{port.get('portid', '')}".strip(":"), port


def _nmap_script(port: ET.Element, script_id: str) -> ET.Element | None:
    return next((s for s in port.iter("script") if s.get("id") == script_id), None)


def _table_elems(table: ET.Element) -> dict[str, str]:
    """The ``<elem key=…>`` children of one nmap table, as a dict."""
    return {e.get("key", ""): (e.text or "") for e in table.findall("elem")}


def parse_nmap_ssl_xml(xml: str | bytes, kb: KnowledgeBase,
                       endpoint: str = "") -> list[Finding]:
    """Ingest ``nmap --script ssl-enum-ciphers,ssl-cert -oX -`` output.

    Pure (no subprocess), so it is unit-testable against fixture XML. ``ssl-enum-ciphers``
    reports, per protocol version, *every* cipher suite the server accepts — each with the
    negotiated key-exchange group in ``kex_info`` (``ecdh_x25519``, ``rsa 2048``, ``dh 2048``)
    — and ``ssl-cert`` hands over the served certificate as PEM, which goes through the same
    X.509 parser as certificates at rest. Suite names run through the same ``_cipher_algos``
    decomposition as the testssl and built-in-probe paths, so all three tiers produce
    identically-shaped findings.
    """
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return []
    findings: list[Finding] = []

    for label, port in _nmap_ports(root):
        ep = endpoint or label
        # one algorithm inventory per endpoint: the helpers below close over *this* port's
        # state, so a document covering several ports cannot merge their findings
        by_algo: dict[str, Finding] = {}
        seen: set[tuple] = set()

        def add_algo(algo, raw: str, evidence: str, parent: str | None,
                     ep=ep, by_algo=by_algo) -> None:
            """One finding per algorithm; repeat sightings only extend its protocol edges."""
            prior = by_algo.get(algo.canonical)
            meta = pcap.suite_meta(algo, raw, parent)
            if prior is not None:
                pcap._merge_meta(prior.metadata, meta)
                return
            f = Finding(
                raw=raw, asset_type=AssetType.ALGORITHM, algorithm=algo,
                location=_loc(ep, raw), evidence=evidence, detector="nmap-ssl",
                confidence=0.9, confidence_level="literal", metadata=meta)
            by_algo[algo.canonical] = f
            findings.append(f)

        enum = _nmap_script(port, "ssl-enum-ciphers")
        for version in (enum.findall("table") if enum is not None else []):
            name = version.get("key", "")
            pf = _protocol_finding(_VERSION_ALIASES.get(name, name), ep)
            parent = None
            if pf is not None and ("proto", pf.algorithm.canonical) not in seen:
                seen.add(("proto", pf.algorithm.canonical))
                findings.append(pf)
            if pf is not None:
                parent = pf.algorithm.canonical
            for group in version.findall("table"):
                if group.get("key") != "ciphers":
                    continue
                for suite in group.findall("table"):
                    row = _table_elems(suite)
                    sname = row.get("name", "")
                    for algo in _cipher_algos(sname, kb):
                        add_algo(algo, sname,
                                 f"TLS cipher '{algo.canonical}' from suite {sname} "
                                 f"({name}) (nmap ssl-enum-ciphers)", parent)
                    # kex_info names the *actual* group/key size negotiated for the suite
                    # (e.g. `ecdh_x25519` -> X25519, `rsa 2048` -> RSA-2048) — detail the
                    # suite name alone does not carry.
                    kex = row.get("kex_info", "")
                    for algo in _cipher_algos(kex, kb) if kex else []:
                        add_algo(algo, kex,
                                 f"TLS key exchange '{algo.canonical}' ({kex}) for suite "
                                 f"{sname} ({name}) (nmap ssl-enum-ciphers)", parent)
        cert = _nmap_script(port, "ssl-cert")
        pem = _table_elems(cert).get("pem", "") if cert is not None else ""
        if pem.strip():
            findings.extend(_cert_findings(pem.encode(), ep, kb))
    return findings


# ----------------------------------------------------------------------------- #
# testssl.sh JSON adapter (authoritative external oracle)
# ----------------------------------------------------------------------------- #
_TESTSSL_PROTO_IDS = {
    "SSLv2": "SSLv3", "SSLv3": "SSLv3", "TLS1": "TLSv1", "TLS1_1": "TLSv1.1",
    "TLS1_2": "TLSv1.2", "TLS1_3": "TLSv1.3",
}


def parse_testssl_json(data: str | bytes, kb: KnowledgeBase,
                       endpoint: str = "") -> list[Finding]:
    """Ingest a testssl.sh ``--jsonfile`` document into endpoint findings.

    Pure (no subprocess), so it is unit-testable with a small fixture. testssl emits a
    flat list of ``{id, ip, port, severity, finding}`` records; we lift protocol support,
    cipher suites and certificate key/signature algorithms out of it."""
    try:
        doc = json.loads(data)
    except (ValueError, TypeError):
        return []
    rows = doc if isinstance(doc, list) else doc.get("scanResult") or doc.get("findings") or []
    if isinstance(rows, dict):
        rows = [rows]
    findings: list[Finding] = []
    seen: dict[tuple, Finding] = {}

    def add(f: Finding, key) -> None:
        if key in seen:
            pcap._merge_meta(seen[key].metadata, f.metadata)
            return
        seen[key] = f
        findings.append(f)

    for row in rows:
        if not isinstance(row, dict):
            continue
        rid = str(row.get("id", ""))
        finding = str(row.get("finding", ""))
        ep = endpoint or f"{row.get('ip', '')}:{row.get('port', '')}".strip(":")
        low = finding.lower()

        if rid in _TESTSSL_PROTO_IDS and ("offered" in low and "not offered" not in low):
            pf = _protocol_finding(_TESTSSL_PROTO_IDS[rid], ep)
            if pf:
                add(pf, ("proto", _TESTSSL_PROTO_IDS[rid]))
        elif rid.startswith("cipher") and "x" in rid:
            # e.g. finding "xc030   ECDHE-RSA-AES256-GCM-SHA384 ..." — pull the suite token
            for tok in finding.split():
                if "-" in tok and tok.upper() == tok:
                    for algo in _cipher_algos(tok, kb):
                        add(Finding(
                            raw=tok, asset_type=AssetType.ALGORITHM, algorithm=algo,
                            location=_loc(ep, tok),
                            evidence=f"TLS cipher '{algo.canonical}' from suite {tok} (testssl)",
                            detector="testssl", confidence=0.9, confidence_level="literal",
                            metadata=pcap.suite_meta(algo, tok, None)),
                            ("cipher", algo.canonical))
                    break
        elif rid.startswith("FS_") and any(k in rid.lower() for k in ("curve", "group", "kem")):
            # forward-secrecy groups / KEMs (e.g. FS_ECDHE_curves: "prime256v1 X25519
            # X25519MLKEM768"): the key-exchange view, hybrid post-quantum groups included
            for tok in finding.replace(",", " ").split():
                for algo in _group_algos(tok, kb):
                    add(Finding(
                        raw=tok, asset_type=AssetType.ALGORITHM, algorithm=algo,
                        location=_loc(ep, tok),
                        evidence=f"TLS key-exchange group '{algo.canonical}' ({tok}) offered "
                                 f"(testssl {rid})",
                        detector="testssl", confidence=0.9, confidence_level="literal"),
                        ("group", algo.canonical))
        elif rid in ("cert_signatureAlgorithm", "cert_keySize", "cert_keyStrength"):
            for algo in _cipher_algos(finding, kb):
                add(Finding(
                    raw=finding, asset_type=AssetType.ALGORITHM, algorithm=algo,
                    location=_loc(ep, rid),
                    evidence=f"certificate {algo.canonical} ({finding}) (testssl)",
                    detector="testssl", confidence=0.9, confidence_level="literal"),
                    ("cert", algo.canonical))
    return findings
