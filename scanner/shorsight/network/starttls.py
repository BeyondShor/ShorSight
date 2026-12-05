"""Upgrade a plaintext service connection to TLS (STARTTLS and its relatives).

Mail, directory and database services usually start in plaintext and switch to TLS on request:
SMTP/Submission (``STARTTLS``, RFC 3207), IMAP (``STARTTLS``, RFC 9051), POP3 (``STLS``,
RFC 2595), FTP (``AUTH TLS``, RFC 4217), LDAP (the StartTLS extended operation, RFC 4511) and
PostgreSQL (``SSLRequest``). Once the server has agreed, the socket carries a TLS handshake like
any other, so every TLS probe — the version matrix, the served certificate and the key-exchange
group probe — runs unchanged on top of it.

A server that does not offer the upgrade is itself a finding: the service is used in cleartext.
"""
from __future__ import annotations

import socket

# port -> application protocol whose upgrade we speak
STARTTLS_PORTS: dict[int, str] = {
    25: "smtp", 587: "smtp", 143: "imap", 110: "pop3", 21: "ftp", 389: "ldap", 5432: "postgres",
}
PROTOCOLS = ("smtp", "imap", "pop3", "ftp", "ldap", "postgres")
_LABEL = {"smtp": "SMTP", "imap": "IMAP", "pop3": "POP3", "ftp": "FTP", "ldap": "LDAP",
          "postgres": "PostgreSQL"}

# LDAPMessage { messageID 1, extendedReq { requestName 1.3.6.1.4.1.1466.20037 } } (RFC 4511 §4.14)
_LDAP_STARTTLS = bytes.fromhex("301d02010177188016") + b"1.3.6.1.4.1.1466.20037"
# PostgreSQL SSLRequest: length 8, code 80877103
_PG_SSLREQUEST = bytes.fromhex("0000000804d2162f")


class NotOffered(Exception):
    """The service answered, but does not offer (or refused) the upgrade to TLS."""


def label(proto: str) -> str:
    return _LABEL.get(proto, proto.upper())


class _Lines:
    """CRLF line reader on a socket that never reads past what the protocol needs, so no
    byte of the server's TLS handshake is swallowed by the plaintext phase."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.buf = b""

    def line(self) -> str:
        while b"\n" not in self.buf:
            chunk = self.sock.recv(1)
            if not chunk:
                raise NotOffered("connection closed during negotiation")
            self.buf += chunk
            if len(self.buf) > 8192:
                raise NotOffered("oversized reply line")
        raw, self.buf = self.buf.split(b"\n", 1)
        return raw.decode("latin-1").rstrip("\r")

    def reply(self) -> tuple[str, list[str]]:
        """A (possibly multi-line) numeric reply: ``250-a`` … ``250 z`` -> ("250", lines)."""
        lines = [self.line()]
        while len(lines[-1]) >= 4 and lines[-1][3] == "-":
            lines.append(self.line())
        return lines[-1][:3], lines


def _send(sock: socket.socket, text: str) -> None:
    sock.sendall(text.encode("ascii") + b"\r\n")


def upgrade(sock: socket.socket, proto: str) -> None:
    """Run the plaintext negotiation on a connected socket; raise NotOffered if refused."""
    if proto == "postgres":
        sock.sendall(_PG_SSLREQUEST)
        if sock.recv(1) != b"S":
            raise NotOffered("server answered the SSLRequest with 'N' (no TLS)")
        return
    if proto == "ldap":
        sock.sendall(_LDAP_STARTTLS)
        resp = sock.recv(4096)
        # extendedResp [APPLICATION 24] carrying resultCode ENUMERATED 0 (success)
        if b"\x78" not in resp[:8] or b"\x0a\x01\x00" not in resp:
            raise NotOffered("StartTLS extended operation refused")
        return
    r = _Lines(sock)
    if proto == "smtp":
        code, _ = r.reply()
        if code != "220":
            raise NotOffered(f"unexpected greeting {code}")
        _send(sock, "EHLO shorsight.invalid")
        code, lines = r.reply()
        if code != "250" or not any(ln[4:].strip().upper().startswith("STARTTLS") for ln in lines):
            raise NotOffered("STARTTLS not advertised in the EHLO reply")
        _send(sock, "STARTTLS")
        code, _ = r.reply()
        if code != "220":
            raise NotOffered(f"STARTTLS answered {code}")
    elif proto == "ftp":
        code, _ = r.reply()
        if code != "220":
            raise NotOffered(f"unexpected greeting {code}")
        _send(sock, "AUTH TLS")
        code, _ = r.reply()
        if code != "234":
            raise NotOffered(f"AUTH TLS answered {code}")
    elif proto == "imap":
        if not r.line().upper().startswith("* OK"):
            raise NotOffered("unexpected IMAP greeting")
        _send(sock, "a1 STARTTLS")
        while True:
            ln = r.line()
            if ln.startswith("a1 "):
                break
        if not ln.upper().startswith("A1 OK"):
            raise NotOffered("STARTTLS refused")
    elif proto == "pop3":
        if not r.line().startswith("+OK"):
            raise NotOffered("unexpected POP3 greeting")
        _send(sock, "STLS")
        if not r.line().startswith("+OK"):
            raise NotOffered("STLS refused")
    else:
        raise ValueError(f"unknown STARTTLS protocol {proto!r}")


def connect(host: str, port: int, timeout: float, proto: str = "") -> socket.socket:
    """A TCP connection ready for a TLS ClientHello: plain for TLS ports, upgraded first for a
    STARTTLS protocol. Raises OSError on network errors and NotOffered on refusal."""
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    if proto:
        try:
            upgrade(sock, proto)
        except BaseException:
            sock.close()
            raise
    return sock


def detect(banner: bytes) -> str:
    """Guess the STARTTLS protocol from a server greeting (for a non-standard port)."""
    head = banner.lstrip()[:200].upper()
    if head.startswith(b"* OK"):
        return "imap"
    if head.startswith(b"+OK"):
        return "pop3"
    if head.startswith(b"220"):
        return "smtp" if b"SMTP" in head or b"MAIL" in head or b"POSTFIX" in head else "ftp"
    return ""
