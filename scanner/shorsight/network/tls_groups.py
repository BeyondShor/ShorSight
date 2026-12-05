"""Which TLS 1.3 key-exchange groups does an endpoint accept, hybrid post-quantum included?

The negotiated *cipher suite* of TLS 1.3 (``TLS_AES_256_GCM_SHA384``) says nothing about the
key exchange, and Python's ``ssl`` module does not expose the negotiated group. Yet the group
is exactly the post-quantum readiness signal of a TLS endpoint: ``X25519MLKEM768`` (quantum-safe
hybrid) versus ``x25519`` (classical only).

This probe asks the server directly, without any cryptography of its own. It sends a TLS 1.3
ClientHello whose ``supported_groups`` names one group and whose ``key_share`` is *empty*
(RFC 8446 §4.2.8 allows that). A server that supports the group must answer with a
HelloRetryRequest selecting it (§4.1.4); one that does not aborts with an alert. No key share
is ever computed, so the probe needs no ML-KEM implementation and works against any server.

Two passes:
  * one ClientHello per known group -> the server's **accepted group set**;
  * one ClientHello offering all groups -> the group the server **prefers**.

Wire codes: IANA TLS Supported Groups registry; hybrids per RFC 10024 (August
2026) and pure ML-KEM per draft-ietf-tls-mlkem.
"""
from __future__ import annotations

import ipaddress
import os
import struct
from concurrent.futures import ThreadPoolExecutor

from ..knowledge.base import KnowledgeBase
from ..model import AssetType, Finding, Location
from . import starttls as starttls_mod

# IANA code -> (wire name, knowledge-base canonical). Order = offer order in the preference pass
# (post-quantum hybrids first, as a modern browser would).
GROUPS: dict[int, tuple[str, str]] = {
    0x11EC: ("X25519MLKEM768", "X25519MLKEM768"),
    0x11EB: ("SecP256r1MLKEM768", "SecP256r1MLKEM768"),
    0x11ED: ("SecP384r1MLKEM1024", "SecP384r1MLKEM1024"),
    0x6399: ("X25519Kyber768Draft00", "X25519Kyber768Draft00"),
    0x0200: ("MLKEM512", "ML-KEM-512"),
    0x0201: ("MLKEM768", "ML-KEM-768"),
    0x0202: ("MLKEM1024", "ML-KEM-1024"),
    0x001D: ("x25519", "X25519"),
    0x001E: ("x448", "X448"),
    0x0017: ("secp256r1", "EC-P256"),
    0x0018: ("secp384r1", "EC-P384"),
    0x0019: ("secp521r1", "EC-P521"),
    0x001F: ("brainpoolP256r1tls13", "EC-BP256"),
    0x0020: ("brainpoolP384r1tls13", "EC-BP384"),
    0x0021: ("brainpoolP512r1tls13", "EC-BP512"),
    0x0100: ("ffdhe2048", "FFDHE-2048"),
    0x0101: ("ffdhe3072", "FFDHE-3072"),
    0x0102: ("ffdhe4096", "FFDHE-4096"),
    0x0103: ("ffdhe6144", "FFDHE-6144"),
    0x0104: ("ffdhe8192", "FFDHE-8192"),
}

# SHA-256("HelloRetryRequest"): the fixed ServerHello.random that marks an HRR (RFC 8446 §4.1.3)
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

_CIPHER_SUITES = (0x1301, 0x1302, 0x1303)
# signature schemes a server may want before it even looks at the groups: ECDSA, RSA-PSS,
# EdDSA, brainpool (RFC 8734) and legacy RSA PKCS#1 — broad, so no server refuses on this
_SIG_ALGS = (0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808,
             0x081A, 0x081B, 0x081C, 0x0809, 0x080A, 0x080B, 0x0401, 0x0501, 0x0601)

_EXT_SNI, _EXT_GROUPS, _EXT_SIGALGS = 0x0000, 0x000A, 0x000D
_EXT_VERSIONS, _EXT_PSK_MODES, _EXT_KEY_SHARE = 0x002B, 0x002D, 0x0033


def _ext(etype: int, body: bytes) -> bytes:
    return struct.pack("!HH", etype, len(body)) + body


def _u16_list(values) -> bytes:
    raw = b"".join(struct.pack("!H", v) for v in values)
    return struct.pack("!H", len(raw)) + raw


def _sni_ok(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return bool(host) and "." in host


def client_hello(host: str, groups) -> bytes:
    """A TLS 1.3 ClientHello offering `groups` with an empty key_share (one TLS record)."""
    exts = b""
    if _sni_ok(host):
        name = host.encode("idna")
        entry = b"\x00" + struct.pack("!H", len(name)) + name
        exts += _ext(_EXT_SNI, struct.pack("!H", len(entry)) + entry)
    exts += _ext(_EXT_VERSIONS, b"\x02\x03\x04")
    exts += _ext(_EXT_GROUPS, _u16_list(groups))
    exts += _ext(_EXT_SIGALGS, _u16_list(_SIG_ALGS))
    exts += _ext(_EXT_PSK_MODES, b"\x01\x01")
    exts += _ext(_EXT_KEY_SHARE, b"\x00\x00")          # client_shares: empty on purpose
    body = (b"\x03\x03" + os.urandom(32)
            + b"\x20" + os.urandom(32)                 # legacy_session_id (middlebox compat)
            + _u16_list(_CIPHER_SUITES) + b"\x01\x00"
            + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def parse_server_hello(data: bytes) -> dict | None:
    """Read the first handshake message of a server flight.

    Returns ``{"hrr": bool, "version": int|None, "group": int|None}`` for a ServerHello /
    HelloRetryRequest, or None for an alert, a non-handshake answer or a truncated read."""
    hs = b""
    pos = 0
    while pos + 5 <= len(data):
        ctype, _ver, length = struct.unpack("!BHH", data[pos:pos + 5])
        frag = data[pos + 5:pos + 5 + length]
        if len(frag) < length or ctype != 0x16:       # alert (0x15), garbage or truncated
            break
        hs += frag
        pos += 5 + length
        if len(hs) >= 4 and len(hs) >= 4 + int.from_bytes(hs[1:4], "big"):
            break
    if len(hs) < 4 or hs[0] != 2:
        return None
    body = hs[4:4 + int.from_bytes(hs[1:4], "big")]
    try:
        p = 2
        random = body[p:p + 32]
        p += 32
        p += 1 + body[p]                               # legacy_session_id_echo
        p += 2 + 1                                     # cipher_suite, compression
        if p + 2 > len(body):
            return {"hrr": random == HRR_RANDOM, "version": None, "group": None}
        end = p + 2 + struct.unpack("!H", body[p:p + 2])[0]
        p += 2
        version = group = None
        while p + 4 <= end:
            etype, elen = struct.unpack("!HH", body[p:p + 4])
            edata = body[p + 4:p + 4 + elen]
            if etype == _EXT_VERSIONS and len(edata) >= 2:
                version = struct.unpack("!H", edata[:2])[0]
            elif etype == _EXT_KEY_SHARE and len(edata) >= 2:
                group = struct.unpack("!H", edata[:2])[0]   # HRR: selected_group; SH: entry.group
            p += 4 + elen
    except (IndexError, struct.error):
        return None
    return {"hrr": random == HRR_RANDOM, "version": version, "group": group}


def _ask(host: str, port: int, groups, timeout: float, starttls: str = "") -> dict | None:
    try:
        with starttls_mod.connect(host, port, timeout, starttls) as sock:
            sock.sendall(client_hello(host, groups))
            data = b""
            while len(data) < 16384:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
                res = parse_server_hello(data)
                if res is not None:
                    return res
                if data[:1] == b"\x15":               # alert: the server refused
                    return None
            return parse_server_hello(data)
    except (OSError, TimeoutError, starttls_mod.NotOffered):
        return None


def probe_groups(host: str, port: int, timeout: float = 5.0, workers: int = 4,
                 starttls: str = "") -> tuple[list[int], int | None]:
    """``(accepted group codes in GROUPS order, preferred group code or None)``.

    An empty accepted list means the endpoint does not speak TLS 1.3 (or refused the probe)."""
    def accepted(code: int) -> bool:
        res = _ask(host, port, [code], timeout, starttls)
        return bool(res and res["version"] == 0x0304 and res["group"] == code)

    codes = list(GROUPS)
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        flags = list(pool.map(accepted, codes))
    ok = [c for c, f in zip(codes, flags) if f]
    preferred = None
    if ok:
        res = _ask(host, port, codes, timeout, starttls)
        if res and res["version"] == 0x0304 and res["group"] in GROUPS:
            preferred = res["group"]
    return ok, preferred


def group_findings(host: str, port: int, kb: KnowledgeBase, accepted: list[int],
                   preferred: int | None, endpoint: str = "") -> list[Finding]:
    """Turn the probe result into endpoint findings, one per accepted group."""
    ep = endpoint or f"{host}:{port}"
    out: list[Finding] = []
    for code in accepted:
        wire, canonical = GROUPS[code]
        algo = kb.by_canonical(canonical)
        if algo is None:
            continue
        pref = " — the server's preferred group" if code == preferred else ""
        out.append(Finding(
            raw=wire, asset_type=AssetType.ALGORITHM, algorithm=algo,
            location=Location(file=ep, line=0, symbol=f"TLS-group:{wire}", source=ep,
                              source_kind="endpoint"),
            evidence=f"TLS 1.3 key-exchange group {wire} (0x{code:04X}) accepted by {ep}{pref}",
            detector="tls-endpoint", confidence=0.95, confidence_level="literal",
            metadata={"partOf": ["TLS1.3"], "tlsGroup": wire,
                      **({"preferredGroup": True} if code == preferred else {})}))
    return out


def probe_tls_groups(host: str, port: int, kb: KnowledgeBase, timeout: float = 5.0,
                     starttls: str = "") -> list[Finding]:
    # mail servers rate-limit connections more readily than web servers: fewer at a time
    accepted, preferred = probe_groups(host, port, timeout, workers=2 if starttls else 4,
                                       starttls=starttls)
    return group_findings(host, port, kb, accepted, preferred)
