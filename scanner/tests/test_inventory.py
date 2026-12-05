"""Tests for the M6 inventory: the served page and the .xlsx export endpoint."""
import json
import zipfile

from shorsight.cbom import build_cbom
from shorsight.detectors import PythonDetector
from shorsight.inventory.server import _page
from shorsight.knowledge.base import default_knowledge_base


def _demo_cbom():
    kb = default_knowledge_base()
    findings = PythonDetector(kb).scan("t.py", "import hashlib\nhashlib.md5(b'x')\n")
    return build_cbom(findings, "demo")


def test_served_page_enables_scan_ui():
    page = _page()
    assert "window.__SERVE__=true" in page
    assert 'id="cbom-data"' in page


def _serve():
    import threading
    from http.server import ThreadingHTTPServer

    from shorsight.inventory.server import _Handler
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, httpd.server_address[1]


def test_serve_export_endpoint_returns_xlsx():
    import io
    import urllib.request
    httpd, port = _serve()
    try:
        body = json.dumps({"cbom": _demo_cbom(), "config": {}}).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/export",
            data=body, headers={"Content-Type": "application/json"})
        data = urllib.request.urlopen(req, timeout=5).read()
        z = zipfile.ZipFile(io.BytesIO(data))          # a valid .xlsx is a valid zip
        assert z.testzip() is None
        assert "xl/workbook.xml" in z.namelist()
        assert "Inventory" in z.read("xl/workbook.xml").decode()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_serve_scan_upload_pcap():
    import struct
    import urllib.request
    pytest = __import__("pytest")
    pytest.importorskip("dpkt")
    import socket

    import dpkt

    def server_hello():
        body = (struct.pack("!H", 0x0303) + b"\x00" * 32 + b"\x00"
                + struct.pack("!H", 0xC02F) + b"\x00" + b"\x00\x00")
        hs = b"\x02" + struct.pack("!I", len(body))[1:] + body
        return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs

    tcp = dpkt.tcp.TCP(sport=443, dport=50000, seq=1, ack=1, off=5,
                       flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, data=server_hello())
    ip = dpkt.ip.IP(src=socket.inet_aton("10.0.0.2"), dst=socket.inet_aton("10.0.0.1"),
                    p=dpkt.ip.IP_PROTO_TCP, data=tcp)
    ip.len = 20 + len(bytes(tcp))
    eth = dpkt.ethernet.Ethernet(src=b"\x00" * 6, dst=b"\x11" * 6,
                                 type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
    import io
    buf = io.BytesIO()
    dpkt.pcap.Writer(buf).writepkt(bytes(eth), ts=1.0)

    httpd, port = _serve()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/scan-upload?name=t.pcap", data=buf.getvalue())
        cbom = json.loads(urllib.request.urlopen(req, timeout=5).read())
        names = {c["name"] for c in cbom["components"]}
        assert {"AES-128-GCM", "ECDH", "TLS1.2"} <= names
        assert any(p["value"] == "t.pcap (network)"
                   for p in cbom["metadata"]["properties"] if p["name"] == "crypto:source")
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_serve_govern_endpoint():
    import urllib.request
    httpd, port = _serve()
    try:
        body = json.dumps({"cbom": _demo_cbom(), "config": {}}).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/govern",
                                     data=body, headers={"Content-Type": "application/json"})
        res = json.loads(urllib.request.urlopen(req, timeout=5).read())
        assert {"compliance", "risk", "camm"} <= set(res)
        assert res["risk"]["params"]["crqcYear"] == 2035          # default TR-02102 config applied
        assert res["compliance"]["compliant"] is False             # MD5 flagged
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_serve_rejects_cross_origin_scan(tmp_path):
    import threading
    import urllib.error
    import urllib.parse
    import urllib.request
    from http.server import ThreadingHTTPServer

    from shorsight.inventory.server import _Handler

    src = tmp_path / "a.py"
    src.write_text("import hashlib\nhashlib.md5(b'x')\n")
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}/api/scan?target=" + urllib.parse.quote(str(src))
    try:
        # cross-origin browser request must be refused
        req = urllib.request.Request(base, headers={"Origin": "https://evil.example"})
        try:
            urllib.request.urlopen(req, timeout=5)
            assert False, "cross-origin scan should be blocked"
        except urllib.error.HTTPError as e:
            assert e.code == 403
        # same-origin (no Origin header) works
        body = urllib.request.urlopen(base, timeout=5).read()
        assert json.loads(body)["specVersion"] == "1.7"
    finally:
        httpd.shutdown()
        httpd.server_close()
