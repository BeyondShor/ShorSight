"""Tests for the pcap (network capture) scanner."""
import socket
import struct

import pytest

dpkt = pytest.importorskip("dpkt")

from shorsight.knowledge.base import default_knowledge_base
from shorsight.network.pcap import decompose_suite, scan_pcap


def _server_hello(code=0xC02F, version=0x0303, supported_version=None) -> bytes:
    if supported_version is None:
        exts = b"\x00\x00"
    else:                                                            # supported_versions ext (43)
        ext = struct.pack("!H", 0x002B) + struct.pack("!H", 2) + struct.pack("!H", supported_version)
        exts = struct.pack("!H", len(ext)) + ext
    body = (struct.pack("!H", version) + b"\x00" * 32 + b"\x00"      # version, random, sid_len
            + struct.pack("!H", code) + b"\x00" + exts)              # suite, compression, extensions
    hs = b"\x02" + struct.pack("!I", len(body))[1:] + body           # handshake: server_hello
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs         # TLS record


def _packet(payload: bytes, sport: int, dport: int) -> bytes:
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, seq=1, ack=1, off=5,
                       flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, data=payload)
    tcp_bytes = bytes(tcp)
    ip = dpkt.ip.IP(src=socket.inet_aton("10.0.0.2"), dst=socket.inet_aton("10.0.0.1"),
                    p=dpkt.ip.IP_PROTO_TCP, data=tcp)
    ip.len = 20 + len(tcp_bytes)
    eth = dpkt.ethernet.Ethernet(src=b"\x00" * 6, dst=b"\x11" * 6,
                                 type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
    return bytes(eth)


def _write_pcap(path, packets):
    with open(path, "wb") as fh:
        w = dpkt.pcap.Writer(fh)
        for i, pkt in enumerate(packets):
            w.writepkt(pkt, ts=float(i))


def test_decompose_suite_components():
    import dpkt.ssl_ciphersuites as csmod
    cs = csmod.BY_CODE[0xC02F]   # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    canons = {a.canonical for _role, a in decompose_suite(cs, default_knowledge_base())}
    assert {"ECDH", "RSA", "AES-128-GCM", "SHA-256"} <= canons


def test_scan_pcap_serverhello_and_cleartext(tmp_path):
    p = tmp_path / "capture.pcap"
    _write_pcap(p, [
        _packet(_server_hello(0xC02F, 0x0303), sport=443, dport=50000),   # TLS ServerHello
        _packet(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", sport=50002, dport=80),  # cleartext HTTP
    ])
    findings = scan_pcap(str(p))
    canons = {f.algorithm.canonical for f in findings if f.algorithm}

    assert {"ECDH", "RSA", "AES-128-GCM", "SHA-256", "TLS1.2"} <= canons
    assert any(f.algorithm and f.algorithm.canonical == "Cleartext-HTTP" and f.is_sink
               for f in findings)
    # the negotiated suite is attached to the TLS protocol finding (protocolProperties.cipherSuites)
    tls = next(f for f in findings if f.algorithm and f.algorithm.canonical == "TLS1.2")
    assert tls.metadata.get("cipherSuites")

    # and it survives into the CBOM with real type + version (not the old hardcoded {type: tls})
    from shorsight.cbom import build_cbom
    cbom = build_cbom(findings, "net")
    comp = next(c for c in cbom["components"] if c["name"] == "TLS1.2")
    pp = comp["cryptoProperties"]["protocolProperties"]
    assert pp["type"] == "tls" and pp["version"] == "1.2"
    assert pp["cipherSuites"] and pp["cipherSuites"][0]["name"]


def test_scan_pcap_tls13_via_supported_versions(tmp_path):
    p = tmp_path / "tls13.pcap"
    # legacy version field says 1.2, supported_versions extension says 1.3
    _write_pcap(p, [_packet(_server_hello(0x1301, version=0x0303, supported_version=0x0304),
                            sport=443, dport=50000)])
    canons = {f.algorithm.canonical for f in scan_pcap(str(p)) if f.algorithm}
    assert "TLS1.3" in canons and "TLS1.2" not in canons


def test_scan_pcap_weak_suite_flagged(tmp_path):
    p = tmp_path / "weak.pcap"
    # TLS_RSA_WITH_RC4_128_SHA (0x0005) over TLS 1.0 (0x0301)
    _write_pcap(p, [_packet(_server_hello(0x0005, 0x0301), sport=443, dport=50000)])
    findings = scan_pcap(str(p))
    by_canon = {f.algorithm.canonical: f.algorithm for f in findings if f.algorithm}
    assert by_canon["RC4"].classical.value == "broken"
    assert by_canon["TLS1.0"].classical.value == "weak"


# ---- TCP reassembly + SSH + QUIC + IKE ---------------------------------
def _udp_packet(payload: bytes, sport: int, dport: int) -> bytes:
    u = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
    u.ulen = 8 + len(payload)
    ip = dpkt.ip.IP(src=socket.inet_aton("10.0.0.2"), dst=socket.inet_aton("10.0.0.1"),
                    p=dpkt.ip.IP_PROTO_UDP, data=u)
    ip.len = 20 + len(bytes(u))
    return bytes(dpkt.ethernet.Ethernet(src=b"\x00" * 6, dst=b"\x11" * 6,
                                        type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def test_tcp_reassembly_split_serverhello(tmp_path):
    sh = _server_hello(0xC02F, 0x0303)
    half = len(sh) // 2
    p = tmp_path / "split.pcap"
    _write_pcap(p, [_packet(sh[:half], sport=443, dport=51000),
                    _packet(sh[half:], sport=443, dport=51000)])     # same flow, 2 segments
    canons = {f.algorithm.canonical for f in scan_pcap(str(p)) if f.algorithm}
    assert {"AES-128-GCM", "ECDH", "RSA", "SHA-256", "TLS1.2"} <= canons


def _ssh_kexinit() -> bytes:
    nl = ["curve25519-sha256,sntrup761x25519-sha512", "ssh-ed25519,rsa-sha2-512",
          "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com",
          "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""]
    pay = bytes([20]) + b"\x00" * 16 + b"".join(
        struct.pack("!I", len(s.encode())) + s.encode() for s in nl) + b"\x00" + b"\x00" * 4
    pad = 8 - ((len(pay) + 5) % 8) or 8
    return struct.pack("!I", 1 + len(pay) + pad) + bytes([pad]) + pay + b"\x00" * pad


def test_ssh_banner_and_kexinit(tmp_path):
    payload = b"SSH-2.0-OpenSSH_9.6\r\n" + _ssh_kexinit()
    p = tmp_path / "ssh.pcap"
    _write_pcap(p, [_packet(payload, sport=22, dport=52000)])
    canons = {f.algorithm.canonical for f in scan_pcap(str(p)) if f.algorithm}
    assert {"SSH", "X25519", "sntrup761x25519-sha512", "Ed25519", "ChaCha20-Poly1305",
            "AES-256-GCM", "HMAC", "SHA-256"} <= canons


def test_quic_initial(tmp_path):
    quic = bytes([0xC3]) + struct.pack("!I", 1) + b"\x00" * 30      # long header, QUIC v1
    p = tmp_path / "quic.pcap"
    _write_pcap(p, [_udp_packet(quic, sport=55000, dport=443)])
    canons = {f.algorithm.canonical for f in scan_pcap(str(p)) if f.algorithm}
    assert {"QUIC", "TLS1.3"} <= canons


def _ike_sa_init() -> bytes:
    def tr(ttype, tid, last):
        return bytes([0 if last else 3, 0]) + struct.pack("!H", 8) + bytes([ttype, 0]) + struct.pack("!H", tid)
    trans = tr(1, 20, False) + tr(2, 5, False) + tr(3, 12, False) + tr(4, 31, True)  # AES-GCM/SHA256/X25519
    prop = bytes([0, 0]) + struct.pack("!H", 8 + len(trans)) + bytes([1, 1, 0, 4]) + trans
    sa = bytes([0, 0]) + struct.pack("!H", 4 + len(prop)) + prop
    hdr = b"\x11" * 8 + b"\x22" * 8 + bytes([33, 0x20, 34, 0x08]) + b"\x00" * 4 + struct.pack("!I", 28 + len(sa))
    return hdr + sa


def test_ikev2_transforms(tmp_path):
    p = tmp_path / "ike.pcap"
    _write_pcap(p, [_udp_packet(_ike_sa_init(), sport=55001, dport=500)])
    canons = {f.algorithm.canonical for f in scan_pcap(str(p)) if f.algorithm}
    assert {"IKEv2", "AES-GCM", "HMAC", "SHA-256", "X25519"} <= canons
