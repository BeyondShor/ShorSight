"""Active endpoint discovery: turn a target spec into a worklist of live services.

The endpoint scan (TLS/SSH configuration enumeration) needs to know *what to probe*.
For a single ``host:port`` the answer is trivial, but to make it "somewhat automated"
for a whole subnet we run **nmap** first as the discovery + fan-out stage: it sweeps
the range, finds which hosts actually have SSH/TLS ports open, and hands back the
worklist. The deep per-service enumeration then happens in ``tls_scan`` / ``ssh_scan``.

nmap is an external binary; when it is absent we fall back to probing the default
ports directly (no host discovery, but a single host still works). All XML parsing is
a pure function so it is unit-testable without nmap installed.
"""
from __future__ import annotations

import ipaddress
import re
import shutil
import socket
import subprocess
from dataclasses import dataclass
from xml.etree import ElementTree as ET

from .starttls import STARTTLS_PORTS as _STARTTLS_PORTS

# ports we treat as TLS-wrapped by default, and plaintext ports upgraded with STARTTLS
# (SMTP/Submission, IMAP, POP3, FTP, LDAP, PostgreSQL — see starttls.py)
TLS_PORTS = {443, 8443, 993, 995, 465, 636, 989, 990, 992, 5061}
SSH_PORTS = {22, 2222}
STARTTLS_PORTS = dict(_STARTTLS_PORTS)
DEFAULT_PORTS = sorted(TLS_PORTS | SSH_PORTS | set(STARTTLS_PORTS))
# nmap service names of plaintext services that upgrade with STARTTLS
_STARTTLS_SERVICE_NAMES = {"smtp": "smtp", "submission": "smtp", "imap": "imap", "pop3": "pop3",
                           "ftp": "ftp", "ldap": "ldap", "postgresql": "postgres"}

# service names nmap reports that mean "speak TLS directly"
_TLS_SERVICE_NAMES = {"https", "ssl", "imaps", "pop3s", "smtps", "ldaps", "ftps",
                      "https-alt", "tls", "xmpp-client"}
NMAP_TIMEOUT = 900  # seconds; a big subnet scan can legitimately take a while

# a subnet larger than this many addresses is refused unless explicitly forced —
# a guardrail against accidentally spraying a corporate /8.
MAX_ADDRESSES = 1 << 16  # a /16


@dataclass(frozen=True)
class Endpoint:
    """A single service to enumerate."""

    host: str
    port: int
    service: str            # "tls" | "ssh"
    starttls: str = ""      # for "tls": the plaintext protocol upgraded first ("smtp", …)

    @property
    def label(self) -> str:
        return f"{self.host}:{self.port}"


def nmap_available() -> bool:
    return shutil.which("nmap") is not None


def service_for_port(port: int) -> str | None:
    if port in SSH_PORTS:
        return "ssh"
    if port in TLS_PORTS or port in STARTTLS_PORTS:
        return "tls"
    return None


def starttls_for_port(port: int) -> str:
    """The STARTTLS protocol a well-known plaintext port speaks, or "" (direct TLS / SSH)."""
    return STARTTLS_PORTS.get(port, "")


# ----------------------------------------------------------------------------- #
# target-spec parsing
# ----------------------------------------------------------------------------- #
_HOSTPORT = re.compile(r"^(?P<host>\[[0-9a-fA-F:]+\]|[^:/]+):(?P<port>\d{1,5})$")


@dataclass
class TargetSpec:
    """A parsed ``netscan`` target: either a concrete host:port, or a host/range
    whose open ports must be discovered."""

    raw: str
    hosts: list[str]                       # expanded addresses / a single hostname
    port: int | None = None                # set only for an explicit host:port
    is_range: bool = False                 # CIDR / dash range -> needs discovery
    address_count: int = 1                 # theoretical size (for the range guardrail)
    error: str | None = None


def parse_target(raw: str) -> TargetSpec:
    """Parse one target string into a `TargetSpec` (no network I/O)."""
    raw = raw.strip()

    # explicit host:port (IPv6 must be bracketed to disambiguate from the colons)
    m = _HOSTPORT.match(raw)
    if m:
        host = m.group("host").strip("[]")
        port = int(m.group("port"))
        if not 0 < port <= 65535:
            return TargetSpec(raw, [], error=f"invalid port in '{raw}'")
        return TargetSpec(raw, [host], port=port)

    # CIDR block -> hand the CIDR straight to nmap (never expand a /8 to 16M strings)
    if "/" in raw:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError as e:
            return TargetSpec(raw, [], error=f"invalid network '{raw}': {e}")
        return TargetSpec(raw, [str(net)], is_range=True,
                          address_count=max(net.num_addresses, 1))

    # bare IP address
    try:
        ipaddress.ip_address(raw)
        return TargetSpec(raw, [raw])
    except ValueError:
        pass

    # a hostname (single host, ports discovered)
    if raw:
        return TargetSpec(raw, [raw])
    return TargetSpec(raw, [], error="empty target")


def local_cidr() -> str | None:
    """Best-effort local /24 (or the interface prefix on Linux) for ``--local``.

    Finds the address of the interface that reaches the default route, then the
    matching prefix. Never sends a packet (the UDP socket is unconnected on the
    wire — ``connect`` on a datagram socket only sets the default peer)."""
    ip = _primary_ipv4()
    if not ip:
        return None
    prefix = _iface_prefix(ip)
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    return str(net)


def _primary_ipv4() -> str | None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))       # TEST-NET-1: routable-looking, never contacted
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def _iface_prefix(ip: str, default: int = 24) -> int:
    """Read the real netmask prefix for `ip` from `ip -o addr` on Linux; else /24."""
    if not shutil.which("ip"):
        return default
    try:
        out = subprocess.run(["ip", "-o", "-f", "inet", "addr", "show"],
                             capture_output=True, check=False, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return default
    for line in out.splitlines():
        m = re.search(rf"\b{re.escape(ip)}/(\d+)\b", line)
        if m:
            return int(m.group(1))
    return default


# ----------------------------------------------------------------------------- #
# nmap
# ----------------------------------------------------------------------------- #
def parse_nmap_xml(xml: str | bytes) -> list[Endpoint]:
    """Parse nmap ``-oX`` output into the SSH/TLS endpoints worth enumerating.

    Pure: no process is run here, so it is fully unit-testable with fixture XML."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return []
    out: list[Endpoint] = []
    for host in root.iter("host"):
        status = host.find("status")
        if status is not None and status.get("state") not in (None, "up"):
            continue
        addr = ""
        for a in host.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr", "")
                break
        if not addr:
            continue
        ports = host.find("ports")
        if ports is None:
            continue
        for port in ports.findall("port"):
            if port.get("protocol") != "tcp":
                continue
            st = port.find("state")
            if st is None or st.get("state") != "open":
                continue
            portid = int(port.get("portid", "0") or 0)
            svc = port.find("service")
            name = (svc.get("name", "") if svc is not None else "").lower()
            tunnel = (svc.get("tunnel", "") if svc is not None else "").lower()
            service = _classify(portid, name, tunnel)
            if service:
                upgrade = ""
                if service == "tls" and tunnel != "ssl" and name not in _TLS_SERVICE_NAMES \
                        and portid not in TLS_PORTS:
                    upgrade = _STARTTLS_SERVICE_NAMES.get(name) or STARTTLS_PORTS.get(portid, "")
                out.append(Endpoint(addr, portid, service, upgrade))
    return out


def _classify(port: int, name: str, tunnel: str) -> str | None:
    """Decide whether an open port is an SSH or a (directly-spoken) TLS service."""
    if name == "ssh" or port in SSH_PORTS:
        return "ssh"
    if tunnel == "ssl" or name in _TLS_SERVICE_NAMES or port in TLS_PORTS:
        return "tls"
    if name in _STARTTLS_SERVICE_NAMES or port in STARTTLS_PORTS:
        return "tls"                     # plaintext service, upgraded with STARTTLS
    return None


def discover(hosts: list[str], ports: list[int], timeout: int = NMAP_TIMEOUT
             ) -> tuple[list[Endpoint], str | None]:
    """Run nmap over `hosts`/`ports`, returning (endpoints, error-or-None).

    On any nmap failure the error string is returned so the caller can fall back to
    a direct probe of the default ports."""
    if not nmap_available():
        return [], "nmap not found on PATH"
    port_arg = ",".join(str(p) for p in ports)
    cmd = ["nmap", "-Pn", "-sV", "--open", "-p", port_arg, "-oX", "-", *hosts]
    try:
        proc = subprocess.run(cmd, capture_output=True, check=False, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return [], f"nmap timed out after {timeout}s"
    except (OSError, subprocess.SubprocessError) as e:
        return [], f"nmap failed: {e}"
    if proc.returncode != 0:
        return [], f"nmap exited {proc.returncode}: {proc.stderr.strip()[:200]}"
    return parse_nmap_xml(proc.stdout), None


def ping_sweep_count(target: str, timeout: int = 120) -> int | None:
    """Count live hosts in `target` via ``nmap -sn`` (host discovery only).

    Returns None when nmap is unavailable or errors — the caller then falls back to
    the arithmetic address count for its guardrail/prompt."""
    if not nmap_available():
        return None
    try:
        proc = subprocess.run(["nmap", "-sn", "-oX", "-", target],
                             capture_output=True, check=False, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    try:
        root = ET.fromstring(proc.stdout)
    except ET.ParseError:
        return None
    return sum(1 for h in root.iter("host")
               if (h.find("status") is None or h.find("status").get("state") == "up"))
