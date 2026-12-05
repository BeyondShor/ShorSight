"""STARTTLS: mail, directory and database services that upgrade a plaintext connection.

Each test runs a small local server that speaks the protocol's plaintext phase and then a
real TLS 1.3 handshake (Python's ssl), so the whole path — negotiation, version matrix,
served certificate, key-exchange group probe — is exercised end to end."""
import contextlib
import socket
import ssl
import threading

import pytest
from shorsight.knowledge.base import default_knowledge_base
from shorsight.network import discovery, starttls, tls_groups, tls_scan
from shorsight.network import endpoint as E

KB = default_knowledge_base()


def _plain_phase(c: socket.socket, proto: str, offer: bool) -> bool:
    """Run the server side of the plaintext negotiation; True if TLS should follow."""
    f = c.makefile("rb")

    def send(text: str) -> None:
        c.sendall(text.encode() + b"\r\n")

    if proto == "smtp":
        send("220 mail.test ESMTP Postfix")
        f.readline()                                    # EHLO
        send("250-mail.test")
        send("250-STARTTLS" if offer else "250-PIPELINING")
        send("250 8BITMIME")
        if not offer:
            return False
        f.readline()                                    # STARTTLS
        send("220 2.0.0 Ready to start TLS")
    elif proto == "imap":
        send("* OK [CAPABILITY IMAP4rev1 STARTTLS] ready")
        f.readline()
        send("a1 OK Begin TLS negotiation now" if offer else "a1 BAD unknown command")
    elif proto == "pop3":
        send("+OK POP3 ready")
        f.readline()
        send("+OK Begin TLS" if offer else "-ERR not supported")
    elif proto == "ftp":
        send("220 FTP ready")
        f.readline()
        send("234 AUTH TLS ok" if offer else "502 not implemented")
    elif proto == "postgres":
        c.recv(8)
        c.sendall(b"S" if offer else b"N")
    elif proto == "ldap":
        c.recv(64)
        result = b"\x00" if offer else b"\x02"         # success / protocolError
        c.sendall(b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01" + result + b"\x04\x00\x04\x00")
    return offer


@contextlib.contextmanager
def starttls_server(tmp_path, proto: str, offer: bool = True):
    from test_endpoint import _self_signed
    cp, kp = _self_signed(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cp, kp)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    srv.settimeout(0.3)
    stop = threading.Event()

    def serve(c):
        with contextlib.suppress(Exception):
            c.settimeout(3)
            if _plain_phase(c, proto, offer):
                with ctx.wrap_socket(c, server_side=True) as s, contextlib.suppress(Exception):
                    s.recv(1)
        with contextlib.suppress(OSError):
            c.close()

    def loop():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=serve, args=(c,), daemon=True).start()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    try:
        yield srv.getsockname()
    finally:
        stop.set()
        srv.close()
        t.join(2)


@pytest.mark.parametrize("proto", list(starttls.PROTOCOLS))
def test_upgrade_then_tls(tmp_path, proto):
    with starttls_server(tmp_path, proto) as (host, port):
        fs = tls_scan.probe_tls(host, port, KB, timeout=3.0, starttls=proto)
        accepted, preferred = tls_groups.probe_groups(host, port, timeout=3.0, starttls=proto)
    canon = {f.algorithm.canonical for f in fs if f.algorithm}
    assert "TLS1.3" in canon and "RSA-2048" in canon          # handshake + served certificate
    assert 0x001D in accepted and preferred in accepted       # groups probed over STARTTLS


@pytest.mark.parametrize("proto", ["smtp", "imap", "pop3", "ftp", "postgres", "ldap"])
def test_refused_upgrade_is_a_cleartext_finding(tmp_path, proto):
    with starttls_server(tmp_path, proto, offer=False) as (host, port):
        fs = tls_scan.probe_tls(host, port, KB, timeout=3.0, starttls=proto)
    assert len(fs) == 1
    f = fs[0]
    assert f.asset_type.value == "protocol"
    assert f.algorithm.canonical == f"Cleartext-{starttls.label(proto)}"
    assert f.algorithm.classical.value == "broken" and "CWE-319" in f.algorithm.cwe


def test_scan_endpoints_on_a_mail_port_and_banner_detection(tmp_path):
    with starttls_server(tmp_path, "smtp") as (host, port):
        assert E._service_and_upgrade(host, port) == ("tls", "smtp")   # from the 220 greeting
        scan = E.scan_endpoints([f"{host}:{port}"], kb=KB, use_tools=False, use_nmap=False,
                                timeout=3.0)
    canon = {f.algorithm.canonical for f in scan.findings if f.algorithm}
    assert {"TLS1.3", "X25519"} <= canon
    with starttls_server(tmp_path, "smtp", offer=False) as (host, port):
        scan = E.scan_endpoints([f"{host}:{port}"], kb=KB, use_tools=False, use_nmap=False,
                                timeout=3.0)
    assert [f.algorithm.canonical for f in scan.findings] == ["Cleartext-SMTP"]


def test_well_known_ports_and_nmap_services():
    assert discovery.starttls_for_port(25) == "smtp" and discovery.starttls_for_port(587) == "smtp"
    assert discovery.starttls_for_port(143) == "imap" and discovery.starttls_for_port(993) == ""
    assert discovery.service_for_port(5432) == "tls"
    assert {25, 587, 143, 110, 21, 389, 5432} <= set(discovery.DEFAULT_PORTS)
    xml = """<nmaprun><host><status state="up"/><address addr="192.0.2.5" addrtype="ipv4"/>
      <ports>
        <port protocol="tcp" portid="2525"><state state="open"/><service name="smtp"/></port>
        <port protocol="tcp" portid="465"><state state="open"/><service name="smtp" tunnel="ssl"/></port>
        <port protocol="tcp" portid="143"><state state="open"/><service name="imap"/></port>
        <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
      </ports></host></nmaprun>"""
    eps = {(e.port, e.service, e.starttls) for e in discovery.parse_nmap_xml(xml)}
    assert eps == {(2525, "tls", "smtp"), (465, "tls", ""), (143, "tls", "imap")}


def test_banner_detection():
    assert starttls.detect(b"220 mx.example ESMTP Postfix\r\n") == "smtp"
    assert starttls.detect(b"220 ProFTPD Server ready\r\n") == "ftp"
    assert starttls.detect(b"* OK Dovecot ready.\r\n") == "imap"
    assert starttls.detect(b"+OK Dovecot ready.\r\n") == "pop3"
    assert starttls.detect(b"\x16\x03\x01") == ""


def test_testssl_gets_the_starttls_flag(monkeypatch):
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        raise OSError("not really running")

    monkeypatch.setattr(E, "_which", lambda name: "/usr/bin/testssl.sh")
    monkeypatch.setattr(E.subprocess, "run", fake_run)
    E.run_testssl("192.0.2.5", 587, "smtp")
    assert calls and calls[0][-3:] == ["--starttls", "smtp", "192.0.2.5:587"]
