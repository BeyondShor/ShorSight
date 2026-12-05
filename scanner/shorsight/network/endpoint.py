"""Active endpoint scan: turn a target spec into a crypto inventory.

Pipeline (the "deployed reality" axis, alongside source code and captured traffic):

    nmap discovery + fan-out  ->  ssh-audit / testssl.sh (authoritative)  ->  CBOM
                                  ├ nmap NSE crypto scripts (middle tier)
                                  └ built-in ssl/ssh probe (fallback)

``scan_endpoints`` returns a ``ScanResult`` identical in shape to a file/repo/pcap scan,
so the CBOM/inventory/governance layers consume it unchanged. Every finding is tagged
``source_kind="endpoint"``.

Only TLS-over-TCP and the SSH transport are enumerated. IPsec/IKE and S/MIME are out of
scope (they need a passive listener or an active peer session — a separate tool), as is
STARTTLS negotiation on plaintext ports.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field

from ..knowledge.base import KnowledgeBase, default_knowledge_base
from ..model import AssetType, Finding
from . import discovery, ssh_scan, starttls, tls_groups, tls_scan

PROBE_TIMEOUT = 6.0
BANNER_TIMEOUT = 1.5      # an SSH banner arrives right after accept; only RTT is at stake
TESTSSL_TIMEOUT = 300
SSH_AUDIT_TIMEOUT = 60
NMAP_NSE_TIMEOUT = 300
# nmap's own crypto NSE scripts: the full offered-suite matrix + served cert (TLS) and the
# installed host key (SSH). nmap is already required for discovery, so this tier is free.
TLS_NSE_SCRIPTS = ("ssl-enum-ciphers", "ssl-cert")
SSH_NSE_SCRIPTS = ("ssh-hostkey",)


@dataclass
class EndpointScan:
    """Result of an active endpoint scan (a ScanResult is built from this)."""

    findings: list[Finding] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)   # scanned host:port labels
    errors: list[str] = field(default_factory=list)
    discovered: int = 0                                   # services found by discovery


# ----------------------------------------------------------------------------- #
# planning: target specs -> concrete endpoints
# ----------------------------------------------------------------------------- #
def plan_endpoints(targets: list[str], use_nmap: bool = True
                   ) -> tuple[list[discovery.Endpoint], list[str]]:
    """Resolve target specs into a concrete endpoint worklist. Returns (endpoints, errors)."""
    endpoints: list[discovery.Endpoint] = []
    errors: list[str] = []
    seen: set = set()

    def push(ep: discovery.Endpoint) -> None:
        key = (ep.host, ep.port, ep.service)
        if key not in seen:
            seen.add(key)
            endpoints.append(ep)

    for raw in targets:
        spec = discovery.parse_target(raw)
        if spec.error:
            errors.append(spec.error)
            continue
        if spec.port is not None:                        # explicit host:port
            service, upgrade = _service_and_upgrade(spec.hosts[0], spec.port)
            push(discovery.Endpoint(spec.hosts[0], spec.port, service, upgrade))
            continue
        # host or range: discover open SSH/TLS ports
        found, err = ([], "nmap disabled")
        if use_nmap:
            found, err = discovery.discover(spec.hosts, discovery.DEFAULT_PORTS)
        if err:
            if spec.is_range:                            # can't fan out a range without nmap
                errors.append(f"{raw}: {err} — cannot scan a range without nmap")
                continue
            errors.append(f"{raw}: {err}; probing default ports directly")
            found = _connect_scan(spec.hosts[0])
        for ep in found:
            push(ep)
    return endpoints, errors


def _service_of(host: str, port: int) -> str:
    return _service_and_upgrade(host, port)[0]


def _service_and_upgrade(host: str, port: int) -> tuple[str, str]:
    """Which protocol to enumerate on an explicitly named port, and the STARTTLS protocol to
    speak first ("" for direct TLS and SSH).

    A well-known port answers this by itself (22 -> ssh, 443 -> tls). For anything else the
    number is only a *guess* — an SSH daemon on 12222 used to be probed as TLS and silently
    yielded nothing. So for unknown ports we ask the service itself: SSH announces itself
    first (``SSH-2.0-…``) while a TLS server stays silent until the client speaks. One
    connection, no external tool, and correct where the port number is not."""
    known = discovery.service_for_port(port)
    if known:
        return known, discovery.starttls_for_port(port)
    try:
        with socket.create_connection((host, port), timeout=BANNER_TIMEOUT) as sock:
            sock.settimeout(BANNER_TIMEOUT)
            try:
                head = sock.recv(256)
            except (TimeoutError, OSError):
                return "tls", ""                 # silent server -> it waits for ClientHello
    except OSError:
        return "tls", ""
    if head.startswith(b"SSH-"):
        return "ssh", ""
    # a greeting in plaintext (220 …, * OK, +OK): a mail/FTP service that upgrades with STARTTLS
    return "tls", starttls.detect(head)


def _connect_scan(host: str) -> list[discovery.Endpoint]:
    """nmap-less fallback for a single host: a plain TCP connect check on default ports."""
    out = []
    for port in discovery.DEFAULT_PORTS:
        try:
            with socket.create_connection((host, port), timeout=2.0):
                service = discovery.service_for_port(port) or "tls"
                out.append(discovery.Endpoint(host, port, service,
                                              discovery.starttls_for_port(port)))
        except OSError:
            continue
    return out


# ----------------------------------------------------------------------------- #
# per-endpoint enumeration
# ----------------------------------------------------------------------------- #
def scan_endpoints(targets: list[str], kb: KnowledgeBase | None = None,
                   use_tools: bool = True, use_nmap: bool = True,
                   timeout: float = PROBE_TIMEOUT) -> EndpointScan:
    """Discover + enumerate every SSH/TLS endpoint behind `targets`."""
    kb = kb or default_knowledge_base()
    result = EndpointScan()
    endpoints, errors = plan_endpoints(targets, use_nmap=use_nmap)
    result.errors.extend(errors)
    result.discovered = len(endpoints)

    for ep in endpoints:
        try:
            if ep.service == "ssh":
                found = _scan_ssh(ep, kb, use_tools, timeout, use_nmap)
            else:
                found = _scan_tls(ep, kb, use_tools, timeout, use_nmap)
        except Exception as e:  # noqa: BLE001 — one bad host must not abort the sweep
            result.errors.append(f"{ep.label}: {e}")
            continue
        if found:
            result.findings.extend(found)
            result.endpoints.append(ep.label)
    return result


def _scan_tls(ep: discovery.Endpoint, kb, use_tools: bool, timeout: float,
              use_nmap: bool = True) -> list[Finding]:
    found = _scan_tls_suites(ep, kb, use_tools, timeout, use_nmap)
    if any(f.algorithm and f.algorithm.canonical.startswith("Cleartext-") for f in found):
        return found                     # the service refused STARTTLS: nothing to probe
    # always additive: the TLS 1.3 key-exchange groups (hybrid PQC included) are invisible
    # to the cipher-suite view of every tier, and they are the post-quantum signal
    groups = tls_groups.probe_tls_groups(ep.host, ep.port, kb, timeout, starttls=ep.starttls)
    if groups:
        _attach_groups(found, groups)
    return _merge(found, groups)


def _attach_groups(found: list[Finding], groups: list[Finding]) -> None:
    """A group accepted over TLS 1.3 implies TLS 1.3 itself; make sure the protocol asset
    exists so the group's ``partOf`` edge has a target."""
    if any(f.asset_type == AssetType.PROTOCOL and f.algorithm
           and f.algorithm.canonical == "TLS1.3" for f in found):
        return
    pf = tls_scan._protocol_finding("TLSv1.3", groups[0].location.file)
    if pf:
        found.append(pf)


def _scan_tls_suites(ep: discovery.Endpoint, kb, use_tools: bool, timeout: float,
                     use_nmap: bool = True) -> list[Finding]:
    if use_tools and testssl_available():
        data, _ = run_testssl(ep.host, ep.port, ep.starttls)   # on error, fall back
        if data:
            return tls_scan.parse_testssl_json(data, kb, ep.label)
    if use_tools and use_nmap and discovery.nmap_available():
        # middle tier: nmap's ssl-enum-ciphers yields the *complete* offered-suite matrix,
        # which the built-in probe (one negotiated suite per version) cannot reach.
        xml, _ = run_nmap_nse(ep.host, ep.port, TLS_NSE_SCRIPTS)
        found = tls_scan.parse_nmap_ssl_xml(xml, kb, ep.label) if xml else []
        if found:
            return found
    return tls_scan.probe_tls(ep.host, ep.port, kb, timeout, starttls=ep.starttls)


def _scan_ssh(ep: discovery.Endpoint, kb, use_tools: bool, timeout: float,
              use_nmap: bool = True) -> list[Finding]:
    if use_tools and ssh_audit_available():
        data, _ = run_ssh_audit(ep.host, ep.port)   # on tool error, fall back to the probe
        if data:
            return ssh_scan.parse_ssh_audit_json(data, kb, ep.label)
    found = ssh_scan.probe_ssh(ep.host, ep.port, kb, timeout)
    if use_tools and use_nmap and discovery.nmap_available():
        # additive, not a fallback: the KEXINIT probe reports the *offered* algorithms,
        # nmap's ssh-hostkey the *installed* host key including its size.
        xml, _ = run_nmap_nse(ep.host, ep.port, SSH_NSE_SCRIPTS)
        if xml:
            found = _merge(found, ssh_scan.parse_nmap_ssh_xml(xml, kb, ep.label))
    return found


def _merge(base: list[Finding], extra: list[Finding]) -> list[Finding]:
    """Append `extra` findings for assets `base` does not already carry."""
    have = {(f.asset_type, f.algorithm.canonical if f.algorithm else f.raw) for f in base}
    return base + [f for f in extra
                   if (f.asset_type, f.algorithm.canonical if f.algorithm else f.raw)
                   not in have]


# ----------------------------------------------------------------------------- #
# external tool runners (authoritative oracles when installed)
# ----------------------------------------------------------------------------- #
def _which(name: str) -> str | None:
    """Like shutil.which, but also look next to the running interpreter — so a tool
    pip-installed into the *same* venv as ShorSight (e.g. `shorsight[endpoint]` pulls in
    ssh-audit) is found even when that venv is not the activated one on PATH."""
    found = shutil.which(name)
    if found:
        return found
    cand = os.path.join(os.path.dirname(sys.executable), name)
    return cand if os.path.isfile(cand) and os.access(cand, os.X_OK) else None


def testssl_available() -> bool:
    return _which("testssl.sh") is not None or _which("testssl") is not None


def ssh_audit_available() -> bool:
    return _which("ssh-audit") is not None


def run_testssl(host: str, port: int, starttls_proto: str = ""
                ) -> tuple[str | None, str | None]:
    """Run testssl.sh and return (json_text, error)."""
    exe = _which("testssl.sh") or _which("testssl")
    if not exe:
        return None, "testssl.sh not found"
    with tempfile.NamedTemporaryFile("r", suffix=".json", delete=True) as tmp:
        cmd = [exe, "--quiet", "--color", "0", "--jsonfile", tmp.name,
               "--warnings", "batch",
               *(["--starttls", starttls_proto] if starttls_proto else []), f"{host}:{port}"]
        try:
            subprocess.run(cmd, capture_output=True, check=False, text=True,
                                timeout=TESTSSL_TIMEOUT)
        except (OSError, subprocess.SubprocessError) as e:
            return None, f"testssl.sh failed: {e}"
        try:
            with open(tmp.name, encoding="utf-8") as fh:
                text = fh.read()
        except OSError as e:
            return None, str(e)
    return (text or None), None


def run_nmap_nse(host: str, port: int, scripts=TLS_NSE_SCRIPTS
                 ) -> tuple[str | None, str | None]:
    """Run nmap's crypto NSE scripts against one endpoint and return (xml, error).

    Each script is *forced* (``+`` prefix) instead of letting its port rule decide. The port
    rules key off the detected service, which would require ``-sV`` — and version detection
    against a single port costs seconds to tens of seconds, while forcing the script yields
    byte-for-byte the same crypto output in a fraction of a second (measured: 13.4 s with
    ``-sV`` vs 0.16 s forced, 42 suites and the certificate in both). We already know which
    protocol the endpoint speaks; nmap does not have to re-derive it."""
    if not discovery.nmap_available():
        return None, "nmap not found on PATH"
    cmd = ["nmap", "-Pn", "--script", ",".join("+" + s for s in scripts),
           "-p", str(port), "-oX", "-", host]
    try:
        proc = subprocess.run(cmd, capture_output=True, check=False, text=True,
                                   timeout=NMAP_NSE_TIMEOUT)
    except subprocess.TimeoutExpired:
        return None, f"nmap NSE timed out after {NMAP_NSE_TIMEOUT}s"
    except (OSError, subprocess.SubprocessError) as e:
        return None, f"nmap NSE failed: {e}"
    if proc.returncode != 0:
        return None, f"nmap exited {proc.returncode}: {proc.stderr.strip()[:200]}"
    return (proc.stdout or None), None


def run_ssh_audit(host: str, port: int) -> tuple[str | None, str | None]:
    """Run ssh-audit -j and return (json_text, error). Its exit code is nonzero when it
    flags weak algorithms, so we parse stdout regardless of the return code."""
    exe = _which("ssh-audit")
    if not exe:
        return None, "ssh-audit not found"
    cmd = [exe, "-j", "-p", str(port), host]
    try:
        proc = subprocess.run(cmd, capture_output=True, check=False, text=True,
                                   timeout=SSH_AUDIT_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as e:
        return None, f"ssh-audit failed: {e}"
    out = proc.stdout.strip()
    if not out:
        return None, proc.stderr.strip()[:200] or "ssh-audit produced no output"
    try:
        json.loads(out)
    except ValueError:
        return None, "ssh-audit output was not JSON"
    return out, None


# ----------------------------------------------------------------------------- #
# ScanResult adapter (so the CBOM/CLI/inventory path is unchanged)
# ----------------------------------------------------------------------------- #
def to_scan_result(scan: EndpointScan, label: str):
    """Wrap an EndpointScan in a scanner.ScanResult (one source per scanned endpoint)."""
    from ..scanner import ScanResult
    sources = [{"label": ep, "kind": "endpoint"} for ep in scan.endpoints] \
        or [{"label": label, "kind": "endpoint"}]
    name = (scan.endpoints[0] if len(scan.endpoints) == 1 else label)
    return ScanResult(target_name=name, findings=scan.findings,
                      files_scanned=len(scan.endpoints), errors=scan.errors, sources=sources)
