"""Tests for the active endpoint scan (SSH/TLS configuration enumeration).

Covers the pure pieces (target parsing, nmap-XML / ssh-audit / testssl adapters), the
built-in fallback probes against locally-spun TLS and SSH servers, the orchestration,
the CLI authorization gate, and the ack-gated web endpoint — none of which need nmap,
ssh-audit or testssl.sh to be installed.
"""
import contextlib
import datetime
import json
import socket
import ssl
import threading
from pathlib import Path

import pytest
from shorsight.knowledge.base import default_knowledge_base
from shorsight.network import discovery as D
from shorsight.network import scan_endpoints, ssh_scan, tls_scan, to_scan_result

KB = default_knowledge_base()


# --------------------------------------------------------------------------- #
# local servers
# --------------------------------------------------------------------------- #
def _self_signed(tmp_path):
    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    cp, kp = tmp_path / "c.pem", tmp_path / "k.pem"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                   serialization.PrivateFormat.TraditionalOpenSSL,
                   serialization.NoEncryption()))
    return str(cp), str(kp)


@contextlib.contextmanager
def tls_server(tmp_path):
    cp, kp = _self_signed(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cp, kp)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    srv.settimeout(0.3)
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                s = ctx.wrap_socket(c, server_side=True)
                s.recv(16)
                s.close()
            except (OSError, ValueError):
                with contextlib.suppress(OSError):
                    c.close()
    t = threading.Thread(target=loop, daemon=True)
    t.start()
    try:
        yield "127.0.0.1", srv.getsockname()[1]
    finally:
        stop.set()
        t.join(timeout=2)
        srv.close()


def _kexinit_packet():
    nls = ["curve25519-sha256,diffie-hellman-group14-sha1", "ssh-ed25519,rsa-sha2-512",
           "aes128-ctr,aes128-cbc", "aes128-ctr,3des-cbc", "hmac-sha2-256,hmac-md5",
           "hmac-sha2-256,hmac-md5", "none", "none", "", ""]
    payload = bytes([20]) + b"\x00" * 16
    for n in nls:
        b = n.encode()
        payload += len(b).to_bytes(4, "big") + b
    payload += b"\x00" + b"\x00\x00\x00\x00"
    pad = 4
    plen = 1 + len(payload) + pad
    return plen.to_bytes(4, "big") + bytes([pad]) + payload + b"\x00" * pad


@contextlib.contextmanager
def ssh_server():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    srv.settimeout(0.3)
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                c.sendall(b"SSH-2.0-TestServer_1.0\r\n")
                with contextlib.suppress(OSError):
                    c.recv(256)
                c.sendall(_kexinit_packet())
                stop.wait(0.15)
                c.close()
            except (OSError, ValueError):
                with contextlib.suppress(OSError):
                    c.close()
    t = threading.Thread(target=loop, daemon=True)
    t.start()
    try:
        yield "127.0.0.1", srv.getsockname()[1]
    finally:
        stop.set()
        t.join(timeout=2)
        srv.close()


# --------------------------------------------------------------------------- #
# target-spec parsing
# --------------------------------------------------------------------------- #
def test_parse_hostport():
    s = D.parse_target("10.0.0.5:443")
    assert s.hosts == ["10.0.0.5"] and s.port == 443 and not s.is_range and not s.error


def test_parse_ipv6_hostport():
    s = D.parse_target("[::1]:22")
    assert s.hosts == ["::1"] and s.port == 22


def test_parse_bad_port():
    assert D.parse_target("host:99999").error


def test_parse_cidr_not_expanded():
    s = D.parse_target("10.0.0.0/8")           # must NOT materialize 16M addresses
    assert s.is_range and s.address_count == 1 << 24 and len(s.hosts) == 1


def test_parse_hostname():
    s = D.parse_target("example.com")
    assert s.hosts == ["example.com"] and s.port is None and not s.is_range


def test_service_for_port():
    assert D.service_for_port(22) == "ssh"
    assert D.service_for_port(443) == "tls"
    assert D.service_for_port(12345) is None


# --------------------------------------------------------------------------- #
# nmap XML adapter
# --------------------------------------------------------------------------- #
def test_parse_nmap_xml():
    xml = """<nmaprun><host><status state="up"/>
      <address addr="10.0.0.5" addrtype="ipv4"/>
      <ports>
        <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
        <port protocol="tcp" portid="443"><state state="open"/><service name="https" tunnel="ssl"/></port>
        <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
        <port protocol="tcp" portid="25"><state state="closed"/><service name="smtp"/></port>
      </ports></host>
      <host><status state="down"/><address addr="10.0.0.6" addrtype="ipv4"/></host>
    </nmaprun>"""
    eps = D.parse_nmap_xml(xml)
    assert D.Endpoint("10.0.0.5", 22, "ssh") in eps
    assert D.Endpoint("10.0.0.5", 443, "tls") in eps
    assert all(e.port not in (80, 25) for e in eps)          # http/closed dropped
    assert all(e.host != "10.0.0.6" for e in eps)            # down host dropped


def test_parse_nmap_xml_garbage():
    assert D.parse_nmap_xml("not xml") == []


# --------------------------------------------------------------------------- #
# ssh-audit / testssl JSON adapters
# --------------------------------------------------------------------------- #
def test_ssh_audit_adapter():
    doc = {"banner": {"raw": "SSH-2.0-OpenSSH_8.9"},
           "kex": [{"algorithm": "curve25519-sha256"}, {"algorithm": "diffie-hellman-group14-sha1"}],
           "key": [{"algorithm": "ssh-ed25519"}, {"algorithm": "rsa-sha2-512"}],
           "enc": [{"algorithm": "chacha20-poly1305@openssh.com"}, {"algorithm": "aes128-cbc"}],
           "mac": [{"algorithm": "hmac-sha2-256"}, {"algorithm": "hmac-md5"}]}
    fs = ssh_scan.parse_ssh_audit_json(json.dumps(doc), KB, "h:22")
    canon = {f.algorithm.canonical for f in fs if f.algorithm}
    assert {"X25519", "Ed25519", "AES-128-CBC", "MD5", "SHA-1"} <= canon
    assert any(f.asset_type.value == "protocol" for f in fs)     # SSH banner asset
    assert all(f.location.source_kind == "endpoint" for f in fs)


def test_testssl_adapter():
    # ids/finding text taken from real `testssl.sh --jsonfile` output (v3.x): protocol
    # ids TLS1/TLS1_2/SSLv3, cipher ids like "cipher-tls1_2_xc030", cert_* records.
    rows = [{"id": "TLS1", "ip": "h", "port": "443", "finding": "offered (deprecated)"},
            {"id": "TLS1_2", "finding": "offered"},
            {"id": "SSLv3", "finding": "not offered (OK)"},
            {"id": "cipher-tls1_2_xc030",
             "finding": "xc030   ECDHE-RSA-AES256-GCM-SHA384, 256 bit keys"},
            {"id": "cert_keySize", "finding": "RSA 2048 bits"},
            {"id": "cert_signatureAlgorithm", "finding": "SHA256 with RSA"}]
    fs = tls_scan.parse_testssl_json(json.dumps(rows), KB, "h:443")
    canon = {f.algorithm.canonical for f in fs if f.algorithm}
    assert "TLS1.0" in canon and "TLS1.2" in canon
    assert "SSLv3" not in canon              # "not offered" must be excluded
    assert "AES-256-GCM" in canon and "RSA" in canon


def test_adapters_reject_garbage():
    assert tls_scan.parse_testssl_json("{bad", KB) == []
    assert ssh_scan.parse_ssh_audit_json("[]", KB) == []       # not a dict


# --------------------------------------------------------------------------- #
# nmap NSE adapters (middle tier)
# --------------------------------------------------------------------------- #
# Element/table nesting below is taken verbatim from real `nmap 7.94SVN -sV
# --script ssl-enum-ciphers,ssl-cert,ssh-hostkey -oX -` output; only the suite lists are
# trimmed. Note nmap spells TLS 1.0 "TLSv1.0" where Python's ssl module says "TLSv1".
_SSL_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -Pn -sV --script ssl-enum-ciphers,ssl-cert -p 4443">
<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="4443"><state state="open"/>
<service name="pharos" tunnel="ssl" method="table" conf="3"/>
<script id="ssl-enum-ciphers">
<table key="TLSv1.0"><table key="ciphers">
<table><elem key="strength">C</elem><elem key="name">TLS_RSA_WITH_3DES_EDE_CBC_SHA</elem>\
<elem key="kex_info">rsa 2048</elem></table>
</table><elem key="cipher preference">server</elem></table>
<table key="TLSv1.2"><table key="ciphers">
<table><elem key="strength">A</elem><elem key="name">TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384</elem>\
<elem key="kex_info">ecdh_x25519</elem></table>
<table><elem key="strength">A</elem><elem key="name">TLS_RSA_WITH_AES_256_CBC_SHA</elem>\
<elem key="kex_info">rsa 2048</elem></table>
</table></table>
<table key="TLSv1.3"><table key="ciphers">
<table><elem key="strength">A</elem><elem key="name">TLS_AKE_WITH_CHACHA20_POLY1305_SHA256</elem>\
<elem key="kex_info">ecdh_x25519</elem></table>
</table></table>
</script>
<script id="ssl-cert">
<elem key="sig_algo">sha256WithRSAEncryption</elem>
<table key="pubkey"><elem key="type">rsa</elem><elem key="bits">2048</elem></table>
<elem key="pem">%s</elem>
</script>
</port></ports></host></nmaprun>
"""

_SSH_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -Pn -sV --script ssh-hostkey -p 2222">
<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="2222"><state state="open"/>
<service name="ssh" product="OpenSSH" version="9.7" method="probed" conf="10"/>
<script id="ssh-hostkey">
<table><elem key="key">AAAAB3Nz</elem><elem key="bits">3072</elem>\
<elem key="type">ssh-rsa</elem><elem key="fingerprint">aa</elem></table>
<table><elem key="key">AAAAE2Vj</elem><elem key="bits">256</elem>\
<elem key="type">ecdsa-sha2-nistp256</elem><elem key="fingerprint">bb</elem></table>
<table><elem key="key">AAAAC3Nz</elem><elem key="bits">256</elem>\
<elem key="type">ssh-ed25519</elem><elem key="fingerprint">cc</elem></table>
</script>
</port></ports></host></nmaprun>
"""


def test_nmap_ssl_adapter(tmp_path):
    cp, _ = _self_signed(tmp_path)
    xml = _SSL_XML % Path(cp).read_text()
    fs = tls_scan.parse_nmap_ssl_xml(xml, KB, "127.0.0.1:4443")
    canon = {f.algorithm.canonical for f in fs if f.algorithm}
    # the full offered-suite matrix, all three versions (incl. nmap's "TLSv1.0" spelling)
    assert {"TLS1.0", "TLS1.2", "TLS1.3"} <= canon
    assert {"AES-256-GCM", "ChaCha20-Poly1305", "AES-256-CBC"} <= canon
    # kex_info detail the suite name does not carry: the real group / auth key size
    assert {"X25519", "RSA-2048"} <= canon
    # a bare "SHA" in a suite name is the SHA-1 HMAC; "CBC3"/"3DES_EDE" is Triple-DES
    assert "SHA-1" in canon and "3DES" in canon and "DES" not in canon
    assert any(f.asset_type.value == "certificate" for f in fs)   # served cert, same parser
    assert all(f.location.source_kind == "endpoint" for f in fs)
    x25519 = next(f for f in fs if f.algorithm and f.algorithm.canonical == "X25519")
    assert x25519.metadata["partOf"] == ["TLS1.2", "TLS1.3"]       # protocol -> algo edges


def test_nmap_ssh_hostkey_adapter():
    fs = ssh_scan.parse_nmap_ssh_xml(_SSH_XML, KB, "127.0.0.1:2222")
    canon = {f.algorithm.canonical for f in fs if f.algorithm}
    # the *installed* host key with its size — a bare "RSA" would lose the 3072 bits
    assert "RSA-3072" in canon and "RSA" not in canon
    assert {"Ed25519", "ECDSA", "EC-P256"} & canon
    assert all(f.metadata.get("partOf") == ["SSH"] for f in fs)
    assert all(f.detector == "nmap-ssh" for f in fs)


def test_nmap_adapters_tolerate_missing_scripts():
    empty = ('<nmaprun><host><address addr="10.0.0.1" addrtype="ipv4"/><ports>'
             '<port protocol="tcp" portid="22"><state state="open"/></port>'
             "</ports></host></nmaprun>")
    assert ssh_scan.parse_nmap_ssh_xml(empty, KB) == []
    assert tls_scan.parse_nmap_ssl_xml(empty, KB) == []
    assert tls_scan.parse_nmap_ssl_xml("<not xml", KB) == []
    assert ssh_scan.parse_nmap_ssh_xml("<not xml", KB) == []


def test_tls_tier_order_nse_before_builtin_probe(tmp_path, monkeypatch):
    """With testssl.sh absent but nmap present, the NSE tier answers; --no-nmap skips it."""
    from shorsight.network import endpoint as E
    cp, _ = _self_signed(tmp_path)
    xml = _SSL_XML % Path(cp).read_text()
    monkeypatch.setattr(E, "testssl_available", lambda: False)
    monkeypatch.setattr(E.discovery, "nmap_available", lambda: True)
    calls = []

    def fake_nse(host, port, scripts=()):
        calls.append((host, port))
        return xml, None

    monkeypatch.setattr(E, "run_nmap_nse", fake_nse)
    ep = D.Endpoint("127.0.0.1", 4443, "tls")
    found = E._scan_tls(ep, KB, use_tools=True, timeout=1.0, use_nmap=True)
    canon = {f.algorithm.canonical for f in found if f.algorithm}
    assert "AES-256-CBC" in canon           # only the NSE tier enumerates every suite
    assert calls == [("127.0.0.1", 4443)]
    # --no-nmap must not shell out to nmap at all (whatever the probe then finds)
    E._scan_tls(ep, KB, use_tools=True, timeout=1.0, use_nmap=False)
    assert calls == [("127.0.0.1", 4443)]


# --------------------------------------------------------------------------- #
# live built-in probes
# --------------------------------------------------------------------------- #
def test_probe_tls_live(tmp_path):
    with tls_server(tmp_path) as (host, port):
        fs = tls_scan.probe_tls(host, port, KB, timeout=3.0)
    types = {f.asset_type.value for f in fs}
    canon = {f.algorithm.canonical for f in fs if f.algorithm}
    assert "protocol" in types and "certificate" in types
    assert any(c.startswith("TLS1.") for c in canon)
    assert "RSA-2048" in canon                                  # served cert public key
    assert all(f.location.source_kind == "endpoint" for f in fs)


def test_probe_ssh_live():
    with ssh_server() as (host, port):
        fs = ssh_scan.probe_ssh(host, port, KB, timeout=3.0)
    canon = {f.algorithm.canonical for f in fs if f.algorithm}
    assert {"X25519", "Ed25519", "3DES", "MD5"} <= canon        # incl. the weak ones
    assert any(f.asset_type.value == "protocol" for f in fs)


def test_probe_tls_unreachable():
    # nothing listening -> no findings, no exception
    assert tls_scan.probe_tls("127.0.0.1", 1, KB, timeout=1.0) == []


# --------------------------------------------------------------------------- #
# orchestration
# --------------------------------------------------------------------------- #
def test_scan_endpoints_direct(tmp_path):
    with tls_server(tmp_path) as (host, port):
        scan = scan_endpoints([f"{host}:{port}"], kb=KB, use_nmap=False, timeout=3.0)
    assert scan.discovered == 1
    assert scan.endpoints == [f"{host}:{port}"]
    result = to_scan_result(scan, "netscan")
    assert result.sources == [{"label": f"{host}:{port}", "kind": "endpoint"}]
    assert result.findings and all(f.location.source_kind == "endpoint"
                                   for f in result.findings)


def test_explicit_port_service_detected_by_banner(tmp_path):
    """An SSH daemon on a non-SSH port must not be probed as TLS (and vice versa)."""
    from shorsight.network import endpoint as E
    with ssh_server() as (host, port):
        assert E._service_of(host, port) == "ssh"
        eps, _ = E.plan_endpoints([f"{host}:{port}"], use_nmap=False)
        assert [e.service for e in eps] == ["ssh"]
        scan = scan_endpoints([f"{host}:{port}"], kb=KB, use_nmap=False, timeout=3.0)
    canon = {f.algorithm.canonical for f in scan.findings if f.algorithm}
    assert {"X25519", "Ed25519", "3DES"} <= canon        # the SSH KEXINIT was read
    with tls_server(tmp_path) as (host, port):
        assert E._service_of(host, port) == "tls"        # silent server -> TLS
    assert E._service_of("127.0.0.1", 22) == "ssh"       # well-known: no connection needed
    assert E._service_of("127.0.0.1", 443) == "tls"


def test_plan_range_without_nmap_errors():
    from shorsight.network.endpoint import plan_endpoints
    eps, errs = plan_endpoints(["10.0.0.0/30"], use_nmap=False)
    assert eps == [] and errs and "range" in errs[0]


# --------------------------------------------------------------------------- #
# CLI authorization gate
# --------------------------------------------------------------------------- #
def test_cli_netscan_refuses_without_yes_noninteractive(capsys):
    from shorsight.cli import main
    rc = main(["netscan", "127.0.0.1:1", "--no-nmap", "--compact"])
    assert rc == 1
    assert "ACTIVE NETWORK SCAN" in capsys.readouterr().err


def test_cli_netscan_oversized_guard(capsys):
    from shorsight.cli import main
    rc = main(["netscan", "10.0.0.0/8", "--compact"])
    assert rc == 2 and "too large" in capsys.readouterr().err


def test_cli_netscan_bad_target(capsys):
    from shorsight.cli import main
    rc = main(["netscan", "host:99999", "--compact"])
    assert rc == 2


def test_cli_netscan_yes_runs(tmp_path, capsys):
    from shorsight.cli import main
    out = tmp_path / "cbom.json"
    with tls_server(tmp_path) as (host, port):
        rc = main(["netscan", f"{host}:{port}", "--yes", "--no-nmap",
                   "--no-summary", "-o", str(out)])
    assert rc == 0
    cbom = json.loads(out.read_text())
    kinds = {c.get("cryptoProperties", {}).get("assetType")
             for c in cbom["components"] if "cryptoProperties" in c}
    assert {"protocol", "certificate"} <= kinds


# --------------------------------------------------------------------------- #
# web endpoint (ack gate)
# --------------------------------------------------------------------------- #
def _serve():
    from http.server import ThreadingHTTPServer

    from shorsight.inventory.server import _Handler
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, httpd.server_address[1]


def _post(port, path):
    import urllib.error
    import urllib.request
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_web_netscan_requires_ack():
    httpd, port = _serve()
    try:
        code, body = _post(port, "/api/netscan?target=127.0.0.1:1")
        assert code == 403 and "authorization" in body["error"]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_web_netscan_with_ack(tmp_path):
    httpd, port = _serve()
    try:
        with tls_server(tmp_path) as (host, tport):
            code, body = _post(port, f"/api/netscan?target={host}:{tport}&ack=1")
        assert code == 200
        kinds = {c.get("cryptoProperties", {}).get("assetType")
                 for c in body["components"] if "cryptoProperties" in c}
        assert "certificate" in kinds
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_web_netscan_oversized():
    httpd, port = _serve()
    try:
        code, body = _post(port, "/api/netscan?target=10.0.0.0/8&ack=1")
        assert code == 400 and "too large" in body["error"]
    finally:
        httpd.shutdown()
        httpd.server_close()
