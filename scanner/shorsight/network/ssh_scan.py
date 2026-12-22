"""Enumerate a live SSH endpoint's configuration into inventory findings.

Same two-path shape as the TLS scan:

  * **ssh-audit** (``-j``) — the authoritative external oracle: the server's full
    KEX / host-key / cipher / MAC name-lists, each already rated. Ingested from its JSON.
  * **built-in probe** — a dependency-free fallback that speaks just enough of the SSH
    transport protocol (RFC 4253) to read the server's cleartext ``SSH_MSG_KEXINIT``,
    then hands the bytes to the very same parser the pcap analyzer uses. So a captured
    handshake and a live probe produce identical findings.

Everything is tagged ``source_kind="endpoint"``.
"""
from __future__ import annotations

import json
import socket
import xml.etree.ElementTree as ET

from ..detectors import params
from ..knowledge.base import KnowledgeBase
from ..model import AssetType, Finding, Location
from . import pcap

_OUR_BANNER = b"SSH-2.0-ShorSight_probe\r\n"
_MAX_HELLO = 65536


def _loc(endpoint: str, symbol: str = "") -> Location:
    return Location(file=endpoint, line=0, symbol=str(symbol)[:80], source=endpoint,
                    source_kind="endpoint")


def _rows_to_findings(rows, endpoint: str, detector: str) -> list[Finding]:
    """Turn pcap._parse_ssh's (algo, asset_type, symbol, evidence, sink[, meta]) tuples
    into endpoint Findings. The optional metadata carries the owning protocol (`partOf`),
    from which the CBOM builder derives the protocol -> algorithm dependency edge."""
    out: list[Finding] = []
    seen: set[tuple] = set()
    for row in rows:
        algo, asset_type, symbol, evidence, _sink = row[:5]
        meta = row[5] if len(row) > 5 else None
        key = (asset_type, algo.canonical)
        if key in seen:
            continue
        seen.add(key)
        out.append(Finding(
            raw=str(symbol), asset_type=asset_type, algorithm=algo,
            location=_loc(endpoint, symbol),
            evidence=f"{evidence} [{endpoint}]", detector=detector,
            confidence=0.92, confidence_level="literal",
            metadata=pcap._norm_meta(meta)))
    return out


# ----------------------------------------------------------------------------- #
# built-in transport probe (fallback, no external tool)
# ----------------------------------------------------------------------------- #
def probe_ssh(host: str, port: int, kb: KnowledgeBase, timeout: float = 6.0
              ) -> list[Finding]:
    """Read the server banner + KEXINIT and enumerate its offered algorithms."""
    endpoint = f"{host}:{port}"
    hello = _read_hello(host, port, timeout)
    if not hello:
        return []
    rows = list(pcap._parse_ssh(hello, kb))
    return _rows_to_findings(rows, endpoint, "ssh-endpoint")


def _read_hello(host: str, port: int, timeout: float) -> bytes:
    """Connect, exchange identification strings, and read the server's first packet
    (the cleartext KEXINIT). Returns raw bytes shaped exactly like a captured flow."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            buf = bytearray()
            # 1) read the banner line, then send ours so the server proceeds to KEXINIT
            while b"\n" not in buf and len(buf) < 512:
                chunk = sock.recv(512)
                if not chunk:
                    return bytes(buf)
                buf += chunk
            if not buf.startswith(b"SSH-"):
                return b""
            try:
                sock.sendall(_OUR_BANNER)
            except OSError:
                return bytes(buf)
            # 2) keep reading until we have the whole first binary packet after the banner
            nl = buf.find(b"\n")
            while len(buf) < _MAX_HELLO:
                if _has_first_packet(buf, nl):
                    break
                try:
                    chunk = sock.recv(4096)
                except TimeoutError:
                    break
                if not chunk:
                    break
                buf += chunk
            return bytes(buf)
    except OSError:
        return b""


def _has_first_packet(buf: bytes, nl: int) -> bool:
    """True once `buf` holds the complete binary packet that follows the banner line."""
    off = nl + 1
    if off + 5 > len(buf):
        return False
    plen = int.from_bytes(buf[off:off + 4], "big")
    return 0 < plen < _MAX_HELLO and off + 4 + plen <= len(buf)


# ----------------------------------------------------------------------------- #
# ssh-audit JSON adapter (authoritative external oracle)
# ----------------------------------------------------------------------------- #
def parse_ssh_audit_json(data: str | bytes, kb: KnowledgeBase,
                         endpoint: str = "") -> list[Finding]:
    """Ingest an ``ssh-audit -j`` document into endpoint findings.

    Pure (no subprocess), so it is unit-testable with a fixture. ssh-audit reports the
    server's algorithm name-lists under ``kex``/``key``/``enc``/``mac`` (each a list of
    ``{"algorithm": ...}``) plus a ``banner``."""
    try:
        doc = json.loads(data)
    except (ValueError, TypeError):
        return []
    if not isinstance(doc, dict):
        return []
    findings: list[Finding] = []
    seen: set[tuple] = set()

    def add(f: Finding, key) -> None:
        if key not in seen:
            seen.add(key)
            findings.append(f)

    ep = endpoint or _target_label(doc)
    banner = ((doc.get("banner") or {}).get("raw")
              if isinstance(doc.get("banner"), dict) else doc.get("banner")) or ""
    if banner:
        from ..model import ClassicalStatus
        classical = (ClassicalStatus.BROKEN if str(banner).startswith("SSH-1.")
                     else ClassicalStatus.SECURE)
        algo = pcap._simple_protocol("SSH", f"SSH transport — {banner}", classical)
        add(Finding(raw=str(banner), asset_type=AssetType.PROTOCOL, algorithm=algo,
                    location=_loc(ep, banner),
                    evidence=f"SSH banner: {banner} [{ep}]", detector="ssh-audit",
                    confidence=0.92, confidence_level="literal"), ("proto", "SSH"))

    roles = {"kex": "KEX", "key": "host-key", "enc": "cipher", "mac": "MAC"}
    for field, role in roles.items():
        for entry in doc.get(field) or []:
            name = entry.get("algorithm") if isinstance(entry, dict) else entry
            if not name:
                continue
            for algo in pcap._token_algos(str(name), kb):
                add(Finding(
                    raw=str(name), asset_type=AssetType.ALGORITHM, algorithm=algo,
                    location=_loc(ep, name),
                    evidence=f"SSH {role} '{algo.canonical}' ({name}) [{ep}]",
                    detector="ssh-audit", confidence=0.92, confidence_level="literal",
                    metadata=pcap.suite_meta(algo, str(name), "SSH")),
                    (role, algo.canonical))
    return findings


# ----------------------------------------------------------------------------- #
# nmap NSE adapter (the *served* host key, with its size)
# ----------------------------------------------------------------------------- #
def parse_nmap_ssh_xml(xml: str | bytes, kb: KnowledgeBase,
                       endpoint: str = "") -> list[Finding]:
    """Ingest ``nmap --script ssh-hostkey -oX -`` output: the host key(s) actually served.

    Pure (no subprocess), so it is unit-testable against fixture XML. This *complements*
    the name-list sources: ``ssh-audit`` and the built-in KEXINIT probe report which host-key
    **algorithms** a server offers, while nmap completes a key exchange and reports the
    **key that is really installed**, including its size — so ``ssh-rsa`` + ``bits=3072``
    becomes the sized asset ``RSA-3072`` rather than a bare ``RSA``.

    Its yield depends on nmap's own SSH implementation being able to negotiate with the
    server: measured against OpenSSH 9.7 it returns the ECDSA/Ed25519 host keys, against
    OpenSSH 10.2 the script stays silent (and this returns ``[]``). It is therefore purely
    additive — never a replacement for the KEXINIT probe.
    """
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return []
    findings: list[Finding] = []
    seen: set[tuple] = set()

    for host in root.iter("host"):
        addr = next((a.get("addr", "") for a in host.findall("address")
                     if a.get("addrtype") in ("ipv4", "ipv6")), "")
        for port in host.iter("port"):
            ep = endpoint or f"{addr}:{port.get('portid', '')}".strip(":")
            script = next((s for s in port.iter("script")
                           if s.get("id") == "ssh-hostkey"), None)
            if script is None:
                continue
            for table in script.findall("table"):
                row = {e.get("key", ""): (e.text or "") for e in table.findall("elem")}
                ktype, bits = row.get("type", ""), row.get("bits", "")
                if not ktype:
                    continue
                algos = list(pcap._token_algos(ktype, kb))
                # a sized RSA host key is more informative than the bare family: build it
                # (the KB may not carry every size, so params.build_rsa fills in)
                if bits.isdigit() and any(a.canonical == "RSA" for a in algos):
                    sized = params.build_rsa(int(bits))
                    algos = [a for a in algos if a.canonical != "RSA"]
                    algos.append(kb.by_canonical(sized.canonical) or sized)
                for algo in algos:
                    key = ("hostkey", algo.canonical)
                    if key in seen:
                        continue
                    seen.add(key)
                    size = f", {bits} bit" if bits else ""
                    findings.append(Finding(
                        raw=ktype, asset_type=AssetType.ALGORITHM, algorithm=algo,
                        location=_loc(ep, ktype),
                        evidence=f"SSH host key '{algo.canonical}' ({ktype}{size}) "
                                 f"[{ep}] (nmap ssh-hostkey)",
                        detector="nmap-ssh", confidence=0.95, confidence_level="literal",
                        metadata=pcap.suite_meta(algo, ktype, "SSH")))
    return findings


def _target_label(doc: dict) -> str:
    tgt = doc.get("target")
    if isinstance(tgt, str):
        return tgt
    if isinstance(tgt, dict):
        host = tgt.get("host") or tgt.get("ip") or ""
        port = tgt.get("port") or ""
        return f"{host}:{port}".strip(":")
    return ""
