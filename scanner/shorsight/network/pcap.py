"""Extract transport-layer cryptography from a packet capture.

Reads a pcap/pcapng with dpkt, **reassembles TCP** per flow (so handshakes split across
segments parse reliably), and inspects the cleartext parts of several protocols:

  * **TLS** — ServerHello negotiated cipher suite (each component normalized through the
    same algorithm DB as source scanning, so it carries a quantum/classical assessment)
    and the negotiated version (SSL3/TLS1.0/1.1 flagged).
  * **SSH** — the banner (version/software) and the KEXINIT name-lists (KEX, host-key,
    cipher, MAC algorithms) — all sent in the clear before the key exchange.
  * **QUIC** — long-header Initial packets -> the QUIC protocol + TLS 1.3 (which QUIC mandates).
  * **IKEv2** — IKE_SA_INIT proposal transforms (ENCR/PRF/INTEG/DH) carried in the clear.
  * well-known **cleartext** ports with payload -> a cleartext finding (CWE-319).

Best-effort: TCP reassembly is in arrival order (fine for in-order captures); encrypted
payloads (QUIC CRYPTO frames, post-KEXINIT SSH) are not decrypted.
"""
from __future__ import annotations

import socket

try:                                    # dpkt is only needed for pcap *file* parsing;
    import dpkt  # the endpoint scanner reuses the pure helpers
except ImportError:                     # below (SSH/TLS name mapping) without it.
    dpkt = None

from ..detectors import params
from ..knowledge.base import KnowledgeBase, default_knowledge_base
from ..model import AssetType, ClassicalStatus, CryptoAlgorithm, Finding, Location, QuantumStatus
from . import tls_groups

_TLS_VERSIONS = {
    0x0300: ("SSL3.0", ClassicalStatus.BROKEN, ["CWE-327"], "SSLv3 is broken (POODLE); must be disabled."),
    0x0301: ("TLS1.0", ClassicalStatus.WEAK, ["CWE-327"], "TLS 1.0 is deprecated (RFC 8996)."),
    0x0302: ("TLS1.1", ClassicalStatus.WEAK, ["CWE-327"], "TLS 1.1 is deprecated (RFC 8996)."),
    0x0303: ("TLS1.2", ClassicalStatus.SECURE, [], "TLS 1.2; security depends on the negotiated suite."),
    0x0304: ("TLS1.3", ClassicalStatus.SECURE, [], "TLS 1.3; modern, forward-secret suites only."),
}
_CLEARTEXT_PORTS = {80: "HTTP", 21: "FTP", 23: "Telnet", 25: "SMTP",
                    110: "POP3", 143: "IMAP", 8080: "HTTP"}
_SKIP_KX_AUTH = {"", "PSK", "SRP", "None", "NULL", "KRB5", "ANON", "anon", "ECCPWD"}
_MAX_FLOW = 65536            # cap the per-flow reassembly buffer

# ---- IKEv2 transform-id maps (RFC 7296 §3.3.2) ----
_IKE_ENCR = {2: "DES", 3: "3DES", 12: "AES", 13: "AES", 18: "AES-GCM", 19: "AES-GCM",
             20: "AES-GCM", 23: "AES", 28: "ChaCha20-Poly1305"}
_IKE_PRF = {2: ("HMAC", "SHA-1"), 4: ("HMAC", "MD5"), 5: ("HMAC", "SHA-256"),
            6: ("HMAC", "SHA-384"), 7: ("HMAC", "SHA-512")}
_IKE_INTEG = {1: ("HMAC", "MD5"), 2: ("HMAC", "SHA-1"), 12: ("HMAC", "SHA-256"),
              13: ("HMAC", "SHA-384"), 14: ("HMAC", "SHA-512")}
_IKE_DH = {1: "DH", 2: "DH", 5: "DH", 14: "DH", 15: "DH", 16: "DH", 17: "DH", 18: "DH",
           19: "EC-P256", 20: "EC-P384", 21: "EC-P521", 28: "EC-BP256",
           31: "X25519", 32: "X448"}


def _ip_str(raw: bytes) -> str:
    fam = socket.AF_INET if len(raw) == 4 else socket.AF_INET6
    try:
        return socket.inet_ntop(fam, raw)
    except (ValueError, OSError):
        return "?"


def _negotiated_version(hello, is_server: bool) -> int | None:
    """The real version from the supported_versions extension (TLS 1.3 hides it there)."""
    for etype, edata in getattr(hello, "extensions", []) or []:
        if etype != 43 or not edata:
            continue
        if is_server and len(edata) >= 2:
            return int.from_bytes(edata[:2], "big")
        if not is_server and len(edata) >= 3:
            best, body = 0, edata[1:]
            for i in range(0, len(body) - 1, 2):
                v = int.from_bytes(body[i:i + 2], "big")
                if v in _TLS_VERSIONS and v > best:
                    best = v
            return best or None
    return None


def _key_share_group(server_hello) -> int | None:
    """The group of a ServerHello's / HelloRetryRequest's key_share extension, if known."""
    for etype, edata in getattr(server_hello, "extensions", []) or []:
        if etype == 51 and edata and len(edata) >= 2:
            code = int.from_bytes(edata[:2], "big")
            return code if code in tls_groups.GROUPS else None
    return None


def _protocol_algo(version_code: int) -> CryptoAlgorithm | None:
    info = _TLS_VERSIONS.get(version_code)
    if not info:
        return None
    canonical, classical, cwe, rationale = info
    return CryptoAlgorithm(canonical=canonical, name=canonical, primitive="protocol",
                           family="protocol", classical=classical,
                           quantum=QuantumStatus.UNKNOWN, cwe=list(cwe), rationale=rationale)


def _cleartext_algo(proto: str) -> CryptoAlgorithm:
    return CryptoAlgorithm(
        canonical=f"Cleartext-{proto}", name="Cleartext", primitive="protocol",
        family="protocol", classical=ClassicalStatus.BROKEN, quantum=QuantumStatus.UNKNOWN,
        cwe=["CWE-319"],
        rationale=f"{proto} traffic observed without TLS — sensitive data sent in cleartext.")


def _simple_protocol(canonical: str, rationale: str,
                     classical=ClassicalStatus.UNKNOWN) -> CryptoAlgorithm:
    return CryptoAlgorithm(canonical=canonical, name=canonical, primitive="protocol",
                           family="protocol", classical=classical,
                           quantum=QuantumStatus.UNKNOWN, rationale=rationale)


def decompose_suite(cs, kb: KnowledgeBase) -> list[tuple[str, CryptoAlgorithm]]:
    """Map a dpkt CipherSuite's components to assessed algorithms via normalization."""
    out: list[tuple[str, CryptoAlgorithm]] = []
    seen: set[str] = set()

    def take(role: str, token: str) -> None:
        if not token:
            return
        algo = kb.normalize(token)
        if algo and algo.canonical not in seen:
            seen.add(algo.canonical)
            out.append((role, algo))

    if cs.kx not in _SKIP_KX_AUTH:
        take("key-exchange", cs.kx)
    if not getattr(cs, "anonymous", False) and cs.auth not in _SKIP_KX_AUTH:
        take("authentication", cs.auth)
    if cs.encoding and cs.encoding != "NULL":
        take("cipher", cs.encoding)
    if cs.mac and cs.mac not in ("AEAD", "None", ""):
        take("mac/prf", "SHA-1" if cs.mac.upper() == "SHA" else cs.mac)
    return out


def _token_algos(token: str, kb: KnowledgeBase) -> list[CryptoAlgorithm]:
    """An SSH/config-style algorithm name -> assessed algorithms (curve-aware)."""
    out, seen = [], set()
    for a in kb.matches_in_name(token):
        for canon in params.neutralize_ec(a):
            algo = kb.by_canonical(canon)
            if algo and algo.canonical not in seen:
                seen.add(algo.canonical)
                out.append(algo)
    low = token.lower()
    if low in params._CURVES:
        ec = params.build_ec(low, primitive="key-agree", name="EC")
        algo = kb.by_canonical(ec.canonical) or ec
        if algo.canonical not in seen:
            out.append(algo)
    return out


# metadata keys whose values are accumulated (rather than overwritten) when the same
# asset is observed again in a capture: the negotiated suites, the owning protocol(s) and
# what an RSA key was seen doing (one suite signs with it, another encrypts to it).
_LIST_META = ("cipherSuites", "partOf", "functions")


def suite_meta(algo, suite: str, parent: str | None) -> dict:
    """Finding metadata for an algorithm taken from a cipher-suite or SSH name."""
    meta: dict = {"partOf": [parent]} if parent else {}
    if algo.name == "RSA" and params.rsa_use(suite.strip()):
        meta["functions"] = params.rsa_use(suite.strip())
    return meta


def _norm_meta(meta) -> dict:
    """Normalize a detector's metadata dict: the accumulating keys become lists."""
    out = dict(meta) if meta else {}
    for key in _LIST_META:
        if key in out and isinstance(out[key], str):
            out[key] = [out[key]]
    return out


def _merge_meta(into: dict, extra: dict) -> None:
    """Union the list-valued metadata of `extra` into `into` (order-preserving)."""
    for key, value in _norm_meta(extra).items():
        if key not in _LIST_META:
            into.setdefault(key, value)
            continue
        cur = into.setdefault(key, [])
        for item in value:
            if item not in cur:
                cur.append(item)


def _reader(fh):
    magic = fh.read(4)
    fh.seek(0)
    if magic == b"\x0a\x0d\x0d\x0a":
        return dpkt.pcapng.Reader(fh)
    return dpkt.pcap.Reader(fh)


def _l4_of(buf: bytes, linktype: int):
    """Return the IP layer for a frame (Ethernet / Linux SLL / raw IP)."""
    try:
        if linktype == dpkt.pcap.DLT_LINUX_SLL:
            return dpkt.sll.SLL(buf).data
        if linktype in (getattr(dpkt.pcap, "DLT_RAW", 12), 101):
            return dpkt.ip.IP(buf)
        return dpkt.ethernet.Ethernet(buf).data
    except Exception:  # noqa: BLE001 — dpkt fails in many ways on hostile frames
        return None


# ----------------------------------------------------------------------------- #
# protocol parsers — each returns (algorithm, asset_type, symbol, evidence, sink)
# ----------------------------------------------------------------------------- #
def _parse_tls(buf: bytes, kb: KnowledgeBase):
    if len(buf) < 3 or buf[0] != 0x16 or buf[1] != 0x03:
        return
    try:
        records = dpkt.ssl.TLS(buf).records
    except Exception:  # noqa: BLE001 — dpkt fails in many ways on hostile records
        return
    for rec in records:
        if rec.type != 22:
            continue
        try:
            hs = dpkt.ssl.TLSHandshake(rec.data)
        except Exception:  # noqa: BLE001, S112 — as above
            continue
        version = (_negotiated_version(hs.data, hs.type == 2)
                   or getattr(hs.data, "version", None) or getattr(rec, "version", None))
        if hs.type in (1, 2) and version:
            palgo = _protocol_algo(version)
            if palgo:
                yield palgo, AssetType.PROTOCOL, palgo.canonical, f"{palgo.canonical} negotiated", False
        if hs.type == 2:
            cs = getattr(hs.data, "ciphersuite", None)
            if cs is None:
                continue
            name = getattr(cs, "name", hex(getattr(cs, "code", 0)))
            # attach the negotiated suite onto the protocol asset (protocolProperties.cipherSuites)
            palgo = _protocol_algo(version) if version else None
            if palgo:
                yield (palgo, AssetType.PROTOCOL, palgo.canonical,
                       f"{palgo.canonical} negotiated", False, {"cipherSuites": [name]})
            # each suite component belongs to the protocol version that negotiated it
            parent = {"partOf": palgo.canonical} if palgo else None
            for role, algo in decompose_suite(cs, kb):
                yield (algo, AssetType.ALGORITHM, name,
                       f"TLS {role} '{algo.canonical}' from suite {name}", False,
                       suite_meta(algo, name, palgo.canonical if palgo else None))
            # TLS 1.3 names the key exchange only in key_share — the post-quantum signal
            # (X25519MLKEM768 vs x25519) that the cipher suite does not carry
            group = _key_share_group(hs.data)
            if group is not None:
                wire, canonical = tls_groups.GROUPS[group]
                galgo = kb.by_canonical(canonical)
                if galgo:
                    how = ("requested by HelloRetryRequest"
                           if getattr(hs.data, "random", b"") == tls_groups.HRR_RANDOM
                           else "negotiated")
                    yield (galgo, AssetType.ALGORITHM, wire,
                           f"TLS key-exchange group {wire} (0x{group:04X}) {how}", False, parent)


def _ssh_namelists(payload: bytes):
    """Yield the 10 KEXINIT name-list strings (after msg byte + 16-byte cookie)."""
    off = 17                                    # 1 (msg=20) + 16 (cookie)
    for _ in range(10):
        if off + 4 > len(payload):
            return
        n = int.from_bytes(payload[off:off + 4], "big")
        off += 4
        if off + n > len(payload):
            return
        yield payload[off:off + n].decode("ascii", "replace")
        off += n


def _parse_ssh(buf: bytes, kb: KnowledgeBase):
    if not buf.startswith(b"SSH-"):
        return
    nl = buf.find(b"\n")
    banner = buf[:nl].decode("ascii", "replace").strip() if nl != -1 else ""
    classical = ClassicalStatus.BROKEN if banner.startswith("SSH-1.") else ClassicalStatus.SECURE
    yield (_simple_protocol("SSH", f"SSH transport — {banner or 'banner seen'}", classical),
           AssetType.PROTOCOL, banner or "SSH", f"SSH banner: {banner}", False)
    # locate the first binary packet (the KEXINIT) right after the banner line
    off = nl + 1 if nl != -1 else len(buf)
    if off + 5 > len(buf):
        return
    plen = int.from_bytes(buf[off:off + 4], "big")
    if not (1 < plen < _MAX_FLOW) or off + 4 + plen > len(buf):
        return
    pad = buf[off + 4]
    payload = buf[off + 5: off + 4 + plen - pad]
    if not payload or payload[0] != 20:         # SSH_MSG_KEXINIT
        return
    lists = list(_ssh_namelists(payload))
    roles = ["KEX", "host-key", "cipher(c2s)", "cipher(s2c)", "MAC(c2s)", "MAC(s2c)"]
    for role, names in zip(roles, lists):
        for tok in names.split(","):
            for algo in _token_algos(tok.strip(), kb):
                yield (algo, AssetType.ALGORITHM, tok.strip(),
                       f"SSH {role} '{algo.canonical}' ({tok.strip()})", False,
                       suite_meta(algo, tok, "SSH"))


_QUIC_VERSIONS = {0x00000001: "QUIC v1", 0x6b3343cf: "QUIC v2",
                  0x51303433: "gQUIC Q043", 0x51303530: "gQUIC Q050"}


def _parse_quic(payload: bytes, kb: KnowledgeBase):
    if len(payload) < 5 or not (payload[0] & 0x80):     # long header form
        return
    ver = int.from_bytes(payload[1:5], "big")
    if ver != 0 and (ver in _QUIC_VERSIONS or (ver & 0xff000000) == 0xff000000):
        name = _QUIC_VERSIONS.get(ver, "QUIC (draft)")
        yield (_simple_protocol("QUIC", f"{name} transport (UDP); always TLS 1.3.",
                                ClassicalStatus.SECURE), AssetType.PROTOCOL, name,
               f"{name} long-header packet", False)
        t13 = _protocol_algo(0x0304)
        yield (t13, AssetType.PROTOCOL, "TLS1.3", "TLS 1.3 (mandated by QUIC)", False,
               {"partOf": "QUIC"})


def _ike_transforms(body: bytes, kb: KnowledgeBase):
    """Walk an IKEv2 SA payload's proposals/transforms -> algorithms."""
    off = 0
    while off + 8 <= len(body):                          # proposal header
        prop_len = int.from_bytes(body[off + 2:off + 4], "big")
        ntrans = body[off + 7]
        toff = off + 8 + body[off + 6]                   # skip optional SPI (size at +6)
        for _ in range(ntrans):
            if toff + 8 > len(body):
                break
            tlen = int.from_bytes(body[toff + 2:toff + 4], "big")
            ttype = body[toff + 4]
            tid = int.from_bytes(body[toff + 6:toff + 8], "big")
            mapping = {1: _IKE_ENCR.get(tid), 4: _IKE_DH.get(tid)}.get(ttype)
            pairs = {2: _IKE_PRF.get(tid), 3: _IKE_INTEG.get(tid)}.get(ttype)
            for canon in ([mapping] if isinstance(mapping, str) else
                          list(pairs) if pairs else []):
                algo = kb.by_canonical(canon)
                if algo:
                    yield (algo, AssetType.ALGORITHM, f"IKE-{ttype}-{tid}",
                           f"IKEv2 transform '{algo.canonical}'", False, {"partOf": "IKEv2"})
            toff += tlen if tlen else 8
        off += prop_len if prop_len else (len(body) - off)


def _parse_ike(payload: bytes, kb: KnowledgeBase):
    if len(payload) < 28 or payload[17] != 0x20:         # version 2.0
        return
    if payload[18] != 34:                                # IKE_SA_INIT exchange
        return
    yield (_simple_protocol("IKEv2", "IPsec IKEv2 key exchange (UDP).",
                            ClassicalStatus.SECURE), AssetType.PROTOCOL, "IKE_SA_INIT",
           "IKEv2 IKE_SA_INIT", False)
    next_payload = payload[16]
    off = 28
    while off + 4 <= len(payload) and next_payload:
        plen = int.from_bytes(payload[off + 2:off + 4], "big")
        if plen < 4 or off + plen > len(payload):
            break
        if next_payload == 33:                           # SA payload
            yield from _ike_transforms(payload[off + 4:off + plen], kb)
        next_payload = payload[off]
        off += plen


# ----------------------------------------------------------------------------- #
def scan_pcap(path: str, kb: KnowledgeBase | None = None) -> list[Finding]:
    if dpkt is None:
        raise RuntimeError('pcap scanning needs the \'dpkt\' package: pip install -e ".[pcap]"')
    kb = kb or default_knowledge_base()
    findings: list[Finding] = []
    seen: set[tuple] = set()
    flows: dict[tuple, bytearray] = {}      # TCP reassembly buffer per directional flow
    flow_done: set[tuple] = set()

    emitted: dict[tuple, Finding] = {}

    def emit(algo, endpoint, src, asset_type, symbol, evidence, sink, meta=None,
             detector="pcap", conf=0.85):
        key = (algo.canonical, endpoint, sink)
        if key in seen:
            # same asset seen again (e.g. ServerHello after ClientHello): merge the
            # list-valued metadata onto the finding already recorded, so neither the
            # negotiated cipher suites nor the owning protocol(s) are lost.
            if meta and key in emitted:
                _merge_meta(emitted[key].metadata, meta)
            return
        seen.add(key)
        f = Finding(
            raw=symbol, asset_type=asset_type, algorithm=algo,
            location=Location(file=f"{src} -> {endpoint}", line=0, symbol=str(symbol)[:60]),
            evidence=f"{evidence} ({endpoint})", is_sink=sink, detector=detector, confidence=conf,
            metadata=_norm_meta(meta))
        emitted[key] = f
        findings.append(f)

    with open(path, "rb") as fh:
        reader = _reader(fh)
        linktype = reader.datalink() if hasattr(reader, "datalink") else 1
        for _ts, buf in reader:
            l4 = _l4_of(buf, linktype)
            ip = getattr(l4, "src", None) is not None and l4 or None
            if ip is None:
                continue
            src, dst = _ip_str(ip.src), _ip_str(ip.dst)
            seg = getattr(ip, "data", None)

            # ---- UDP: QUIC / IKE (stateless, per-datagram) --------------------
            if isinstance(seg, dpkt.udp.UDP):
                payload = bytes(seg.data)
                if not payload:
                    continue
                endpoint = f"{dst}:{seg.dport}"
                if seg.dport in (500, 4500) or seg.sport in (500, 4500):
                    if (seg.dport == 4500 or seg.sport == 4500) and payload[:4] == b"\x00\x00\x00\x00":
                        payload = payload[4:]              # strip the non-ESP marker
                    for row in _parse_ike(payload, kb):
                        emit(row[0], endpoint, src, *row[1:])
                elif seg.dport == 443 or seg.sport == 443:
                    for row in _parse_quic(payload, kb):
                        emit(row[0], endpoint, src, *row[1:])
                continue

            if not isinstance(seg, dpkt.tcp.TCP):
                continue
            tcp = seg
            endpoint = f"{dst}:{tcp.dport}"
            payload = bytes(tcp.data)

            # ---- cleartext well-known ports -----------------------------------
            proto = _CLEARTEXT_PORTS.get(tcp.dport) or _CLEARTEXT_PORTS.get(tcp.sport)
            if payload and proto and payload[0] not in (0x16, 0x14, 0x15, 0x17):
                algo = _cleartext_algo(proto)
                emit(algo, endpoint, src, AssetType.PROTOCOL, proto,
                     f"cleartext {proto} traffic", True, conf=0.7)
                continue

            # ---- TCP reassembly: TLS / SSH ------------------------------------
            if not payload:
                continue
            fkey = (src, tcp.sport, dst, tcp.dport)
            if fkey in flow_done:
                continue
            bufacc = flows.setdefault(fkey, bytearray())
            if len(bufacc) < _MAX_FLOW:
                bufacc += payload
            data = bytes(bufacc)

            results = []
            if data.startswith(b"SSH-"):
                results = list(_parse_ssh(data, kb))
            elif data[:1] == b"\x16" and data[1:2] == b"\x03":
                results = list(_parse_tls(data, kb))
            if results:
                for row in results:
                    emit(row[0], endpoint, src, *row[1:])
                flow_done.add(fkey)             # got what we need from this flow
                flows.pop(fkey, None)
    return findings
