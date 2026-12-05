"""TLS / SSH configuration parser (crypto beyond source code).

An org's *effective* transport crypto is set in config, not code: which TLS versions and
cipher suites a server offers, which SSH ciphers/KEX/MACs are enabled. This reads the
relevant directives from OpenSSH (`sshd_config`/`ssh_config`), nginx, Apache, HAProxy and
`openssl.cnf` and turns their values into inventory findings — TLS versions as *protocol*
assets (TLS 1.0/SSLv3 flagged weak/broken), ciphers/KEX/MACs/curves as *algorithm* assets.

The presence of a recognised directive is the relevance gate, so an unrelated `.conf` yields
nothing. Feeds the protocol/version policy.
"""
from __future__ import annotations

import re

from ..knowledge.base import KnowledgeBase
from ..model import AssetType, Finding, Location
from . import params

CONFIG_EXTENSIONS = {".conf", ".cnf", ".cfg"}
CONFIG_NAMES = {"sshd_config", "ssh_config", "nginx.conf", "httpd.conf",
                "openssl.cnf", "haproxy.cfg"}

# TLS/SSL version token -> KB canonical (matches_in_name mis-tokenises the dotted forms)
_VERSION = {
    "sslv2": "SSL2.0", "ssl2": "SSL2.0", "sslv3": "SSL3.0", "ssl3": "SSL3.0",
    "tlsv1": "TLS1.0", "tlsv1.0": "TLS1.0", "tls1.0": "TLS1.0", "tls1": "TLS1.0",
    "tlsv1.1": "TLS1.1", "tls1.1": "TLS1.1",
    "tlsv1.2": "TLS1.2", "tls1.2": "TLS1.2", "tlsv1_2": "TLS1.2",
    "tlsv1.3": "TLS1.3", "tls1.3": "TLS1.3", "tlsv1_3": "TLS1.3",
}
# directive (lower-cased) -> kind: "proto" | "curve" | "algo"
_DIRECTIVES = {
    # OpenSSH
    "ciphers": "algo", "macs": "algo", "kexalgorithms": "algo",
    "hostkeyalgorithms": "algo", "pubkeyacceptedalgorithms": "algo",
    "pubkeyacceptedkeytypes": "algo", "hostbasedacceptedalgorithms": "algo",
    "casignaturealgorithms": "algo", "gssapikexalgorithms": "algo",
    # nginx / Apache / HAProxy / stunnel
    "ssl_ciphers": "algo", "sslciphersuite": "algo", "ssl_protocols": "proto",
    "sslprotocol": "proto", "ssl_ecdh_curve": "curve", "sslopensslconfcmd": "algo",
    "ssl-default-bind-ciphers": "algo", "ssl-default-server-ciphers": "algo",
    "ssl-default-bind-ciphersuites": "algo", "ssl-default-server-ciphersuites": "algo",
    "ciphers-tls13": "algo", "curves": "curve", "ecdhcurve": "curve",
    # openssl.cnf
    "cipherstring": "algo", "ciphersuites": "algo", "minprotocol": "proto",
    "maxprotocol": "proto", "groups": "curve",
    # generic (e.g. postgres, redis)
    "ssl_min_protocol_version": "proto", "ssl_max_protocol_version": "proto",
    "tls-protocols": "proto", "tls-ciphers": "algo", "tls-ciphersuites": "algo",
}
_DIRECTIVE_LINE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_.\-]+)\s*[=:]?\s+(.+?)\s*;?\s*$")


def _suite_algos(token: str, kb: KnowledgeBase) -> list:
    """Decompose one cipher/KEX/MAC suite name into algorithms.

    Substring matching alone mis-reads two OpenSSL spellings, both of which appear in real
    nginx/HAProxy/openssl.cnf cipher strings:

      * an unqualified ``SHA`` is the **SHA-1** HMAC (``AES256-SHA``, RFC 5246 §A.5) — the
        substring matcher finds no hash at all, so a broken algorithm went unreported;
      * ``CBC3`` is **Triple**-DES (``DES-CBC3-SHA``) — the matcher reports single ``DES``,
        a different algorithm with a different verdict.

    The rules are confined to suite names on purpose: aliasing bare ``sha`` in the knowledge
    base would mis-resolve source-code mentions of "sha" to SHA-1.
    """
    out = list(kb.matches_in_name(token))
    upper = token.upper()
    if "SHA" in upper.replace("-", " ").split() or upper.endswith("-SHA"):
        sha1 = kb.by_canonical("SHA-1")
        if sha1 is not None and not any(a.canonical == "SHA-1" for a in out):
            out.append(sha1)
    if "CBC3" in upper or "3DES" in upper:
        triple = kb.by_canonical("3DES")
        out = [a for a in out if a.canonical != "DES"]
        if triple is not None and not any(a.canonical == "3DES" for a in out):
            out.append(triple)
    return out


def is_config_file(name: str) -> bool:
    low = name.lower()
    return low in CONFIG_NAMES or any(low.endswith(e) for e in CONFIG_EXTENSIONS)


def scan_config(path: str, kb: KnowledgeBase, text: str) -> list[Finding]:
    """Return findings for recognised TLS/SSH directives in a config file."""
    findings: list[Finding] = []
    seen: set = set()

    def emit(canon_or_algo, line, raw, kind_proto):
        algo = kb.by_canonical(canon_or_algo) if isinstance(canon_or_algo, str) else canon_or_algo
        if algo is None:
            return
        is_proto = kind_proto or algo.family == "protocol"
        key = (algo.canonical, line)
        if key in seen:
            return
        seen.add(key)
        findings.append(Finding(
            raw=raw[:48], asset_type=AssetType.PROTOCOL if is_proto else AssetType.ALGORITHM,
            algorithm=algo, location=Location(file=path, line=line, snippet=raw.strip()[:120]),
            evidence=f"{algo.canonical} via config directive", detector="tls-ssh-config",
            confidence=0.9, confidence_level="resolved"))

    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0]
        m = _DIRECTIVE_LINE.match(line)
        if not m:
            continue
        kind = _DIRECTIVES.get(m.group(1).lower())
        if not kind:
            continue
        for tok in re.split(r"[\s,:]+", m.group(2).strip().strip("'\"")):
            t = tok.strip("'\"")
            if not t or t[0] in "!-":           # disabled / removed entry
                continue
            t = t.lstrip("+^=")
            low = t.lower()
            if kind == "proto":
                if low in _VERSION:
                    emit(_VERSION[low], i, raw, True)
            elif kind == "curve":
                if low in params._CURVES:
                    emit(params.build_ec(low, primitive="key-agree", name="EC").canonical, i, raw, False)
                else:
                    for a in kb.matches_in_name(t):
                        for c in params.neutralize_ec(a):
                            emit(c, i, raw, False)
            else:                                # cipher / kex / mac / sig suite name
                for a in _suite_algos(t, kb):
                    for c in params.neutralize_ec(a):
                        emit(c, i, raw, False)
                if low in params._CURVES:
                    emit(params.build_ec(low, primitive="key-agree", name="EC").canonical, i, raw, False)
    return findings
