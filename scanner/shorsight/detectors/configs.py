"""Configuration parser (crypto beyond source code).

An org's *effective* transport crypto is set in config, not code: which TLS versions and
cipher suites a server offers, which key a certificate request asks for, which algorithm
signs a token. This reads the relevant settings and turns their values into findings — TLS
versions as *protocol* assets, everything else as *algorithm* assets.

Covered are OpenSSH, nginx, Apache, HAProxy, Postfix, Dovecot, Caddy, Traefik, OpenVPN,
strongSwan, WireGuard, ``openssl.cnf``, ``java.security``, Spring and other ``.properties``,
Kubernetes and cert-manager manifests, and Terraform. They need no parser each: all of them
boil down to *setting = value*, so one table of setting names serves every format, whether
it is written ``ssl_protocols TLSv1.2;``, ``server.ssl.enabled-protocols=…`` or
``minVersion: VersionTLS12``. An unknown setting is ignored, so an unrelated file yields
nothing. Command lines in scripts, Dockerfiles and pipelines go to :mod:`.commands`.
"""
from __future__ import annotations

import os
import re

from ..knowledge.base import KnowledgeBase
from ..model import AssetType, Finding, Location
from . import params
from .commands import COMMAND_EXTENSIONS, COMMAND_NAMES, scan_commands

_YAML = {".yml", ".yaml"}
_KEY_VALUE_ONLY = _YAML | {".properties", ".toml", ".tf", ".tfvars", ".hcl"}
CONFIG_EXTENSIONS = ({".conf", ".cnf", ".cfg", ".ini", ".ovpn", ".cf"} | _KEY_VALUE_ONLY
                     | COMMAND_EXTENSIONS)
CONFIG_NAMES = {"sshd_config", "ssh_config", "caddyfile", "java.security"} | COMMAND_NAMES
_LOCKFILES = {"pnpm-lock.yaml", "poetry.lock", "uv.lock"}

_ALL_TLS = ("TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3")
_TLS_NAME = re.compile(r"(?:version)?(ssl|tls)[v_-]*([123])(?:[._]?([0-3]))?")


def _keys(kind: str, names: str) -> dict:
    return dict.fromkeys(names.split(), kind)


# last part of a setting name, lower-cased and without separators -> what its value is
_SETTINGS = {
    **_keys("proto", "sslprotocol sslprotocols enabledprotocols protocols tlsprotocols "
                     "minprotocol minversion tlsminversion mintlsversion minimumtlsversion "
                     "minimaltlsversion minimumprotocolversion tlsversionmin sslminprotocolversion "
                     "sslminprotocol smtpdtlsprotocols smtptlsprotocols lmtptlsprotocols "
                     "smtpdtlsmandatoryprotocols smtptlsmandatoryprotocols"),
    # an upper bound names the newest version, which says nothing about weak ones
    **_keys("proto", "maxprotocol maxversion tlsmaxversion sslmaxprotocolversion tlsversionmax"),
    **_keys("denied", "jdk.tls.disabledalgorithms"),
    **_keys("suites", "ciphers sslciphers sslciphersuite ciphersuites cipherstring tlsciphers "
                      "tlsciphersuites sslcipherlist tlscipher ssldefaultbindciphers "
                      "ssldefaultserverciphers ssldefaultbindciphersuites "
                      "ssldefaultserverciphersuites cipherstls13 sslopensslconfcmd macs "
                      "kexalgorithms hostkeyalgorithms pubkeyacceptedalgorithms "
                      "pubkeyacceptedkeytypes hostbasedacceptedalgorithms casignaturealgorithms "
                      "gssapikexalgorithms cipher dataciphers dataciphersfallback ncpciphers "
                      "ike esp ah proposals espproposals ahproposals smtpdtlsmandatoryciphers "
                      "smtpdtlsciphers smtptlsmandatoryciphers smtptlsciphers "
                      "smtpdtlsexcludeciphers"),
    **_keys("suites", "auth"),                              # OpenVPN: the HMAC digest
    **_keys("curve", "curves groups curvepreferences ecdhcurve sslecdhcurve tlsgroups "
                     "ecdhcurves ecdsacurve ellipticcurve smtpdtlseecdhgrade tlseecdhautocurves"),
    **_keys("key", "algorithm algorithms keyalgorithm privatekeyalgorithm signaturealgorithm "
                   "signaturealgorithms signingalgorithm encryptionalgorithm hashalgorithm "
                   "digestalgorithm customermasterkeyspec keyspec keytype ssealgorithm "
                   "jwtalgorithm jwsalgorithm defaultmd"),
    **_keys("size", "size keysize keybits keylength"),
    **_keys("rsasize", "rsabits rsakeysize defaultbits"),
    **_keys("elb", "sslpolicy"),
}
_PAIR = re.compile(r"""^\s*(?:-\s+)?["']?([A-Za-z][\w./-]*)["']?\s*[:=]\s*(.*)$""")
_DIRECTIVE = re.compile(r"^\s*([A-Za-z][\w.-]+)\s+(\S.*)$")
_LIST_ITEM = re.compile(r"""^\s*(?:-\s+(.+)|(["'].+["'],?\s*\]?,?))\s*$""")
_OPENS_LIST = {"", "[", "|", ">", ">-", "|-"}
_IKE_GROUP = re.compile(r"^modp(\d+)$")
_GRADES = {"HIGH", "MEDIUM", "DEFAULT", "ALL"}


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
    if "SHA" in re.split(r"[-_]", upper):
        sha1 = kb.by_canonical("SHA-1")
        if sha1 is not None and not any(a.canonical == "SHA-1" for a in out):
            out.append(sha1)
    if "CBC3" in upper or "3DES" in upper:
        triple = kb.by_canonical("3DES")
        out = [a for a in out if a.canonical != "DES"]
        if triple is not None and not any(a.canonical == "3DES" for a in out):
            out.append(triple)
    return out


def _is_command_file(name: str) -> bool:
    stem, ext = os.path.splitext(name.lower())
    # Dockerfile.prod and Makefile.am are what their first part says
    return ext in COMMAND_EXTENSIONS or stem.split(".")[0] in COMMAND_NAMES


def is_config_file(name: str) -> bool:
    low = name.lower()
    return low not in _LOCKFILES and (
        low in CONFIG_NAMES or os.path.splitext(low)[1] in CONFIG_EXTENSIONS
        or _is_command_file(low))


def _version(token: str) -> str | None:
    """``TLSv1.2``, ``tls1_2``, ``VersionTLS12``, ``TLSv1.2_2021`` -> canonical version."""
    m = _TLS_NAME.fullmatch(re.sub(r"_20\d\d$", "", token.lower()))
    if not m:
        return None
    return f"{m.group(1).upper()}{m.group(2)}.{m.group(3) or 0}"


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Lines without comments, a trailing backslash joined with what follows."""
    out: list[tuple[int, str]] = []
    open_line = None
    for i, raw in enumerate(text.splitlines(), 1):
        if raw.lstrip().startswith(("#", ";", "//")):
            continue
        line = re.sub(r"\s#.*$", "", raw)
        if open_line is not None:
            out[-1] = (open_line, out[-1][1] + " " + line.strip())
        else:
            out.append((i, line))
        if line.rstrip().endswith("\\"):
            open_line = open_line if open_line is not None else i
            out[-1] = (out[-1][0], out[-1][1].rstrip()[:-1])
        else:
            open_line = None
    return out


def _settings(lines, key_value_only: bool):
    """Yield ``(line, kind, key, value)`` for every known setting, block or one-liner."""
    pending = None                              # a setting whose list follows on the next lines
    for line, text in lines:
        item = _LIST_ITEM.match(text) if pending else None
        if item and not _PAIR.match(text):
            yield line, *pending, (item.group(1) or item.group(2))
            continue
        pending = None
        # `{ algorithm: RSA, size: 2048 }` holds several settings, `[a, b]` one list
        for part in re.split(r"[{}]|,\s*(?=[\w.-]+\s*[:=]\s)", text):
            m = _PAIR.match(part) or (None if key_value_only else _DIRECTIVE.match(part))
            if not m:
                continue
            key, value = m.group(1).lower(), m.group(2).strip().rstrip(";").strip()
            kind = _SETTINGS.get(key)
            if kind is None:
                key = re.sub(r"[_-]", "", re.split(r"[./]", key)[-1])
                kind = _SETTINGS.get(key)
            if kind is None:
                continue
            if value in _OPENS_LIST:
                pending = (kind, key)
            else:
                yield line, kind, key, value


def scan_config(path: str, kb: KnowledgeBase, text: str) -> list[Finding]:
    """Return findings for recognised cryptographic settings and commands in a file."""
    findings: list[Finding] = []
    seen: set = set()
    raw_lines = text.splitlines()
    name = os.path.basename(path).lower()
    ext = os.path.splitext(name)[1]

    def emit(algo, line, functions=(), what="config setting", level="resolved") -> None:
        algo = kb.by_canonical(algo) if isinstance(algo, str) else algo
        if algo is None:
            return
        algo = kb.by_canonical(algo.canonical) or algo
        if (algo.canonical, line) in seen:
            return
        seen.add((algo.canonical, line))
        raw = raw_lines[line - 1].strip()
        findings.append(Finding(
            raw=raw[:48], algorithm=algo,
            asset_type=AssetType.PROTOCOL if algo.family == "protocol" else AssetType.ALGORITHM,
            location=Location(file=path, line=line, snippet=raw[:120]),
            evidence=f"{algo.canonical} via {what}", detector="config",
            confidence=0.9, confidence_level=level,
            metadata={"functions": list(functions)} if functions else {}))

    lines = _logical_lines(text)
    if _is_command_file(name) or ext in _YAML:
        scan_commands(lines, raw_lines, kb, _version,
                      lambda algo, line, functions: emit(algo, line, functions, "command line"))
    if _is_command_file(name):
        return findings
    if re.search(r"^\s*\[Interface\]", text, re.MULTILINE) and "PrivateKey" in text:
        at = next(i for i, t in lines if "PrivateKey" in t)
        for canonical in ("X25519", "ChaCha20-Poly1305", "BLAKE2s"):    # WireGuard has no choice
            emit(canonical, at, what="WireGuard")

    sizes: list[tuple[int, int]] = []
    for line, kind, key, value in _settings(lines, ext in _KEY_VALUE_ONLY):
        tokens = [t.strip("\"'") for t in re.split(r"[\s,:\[\]()]+", value)]
        tokens = [t for t in tokens if t]
        if kind == "proto":
            _protocols(tokens, key, line, emit)
        elif kind == "denied":
            # Java allows every version this list does not name
            off = {_version(t) for t in tokens}
            for canonical in ("TLS1.0", "TLS1.1"):
                if canonical not in off:
                    emit(canonical, line, what="missing entry in jdk.tls.disabledAlgorithms")
        elif kind == "elb":
            _aws_policy(value, line, emit)
        elif kind in ("size", "rsasize"):
            bits = next((int(t) for t in tokens if t.isdigit()), 0)
            if bits in params.RSA_SIZES:
                sizes.append((bits, line))
                if kind == "rsasize":
                    emit(params.build_rsa(bits), line)
        else:
            _algorithms(tokens, kind, key, line, kb, emit)

    # `algorithm: RSA` and its size are two settings of the same block
    sized = {f.location.line for f in findings if f.algorithm.canonical.startswith("RSA-")}
    for f in list(findings):
        if f.algorithm.canonical != "RSA":
            continue
        near = [(abs(at - f.location.line), bits, at) for bits, at in sizes
                if abs(at - f.location.line) <= 6]
        if near:
            _, bits, at = min(near)
            if at in sized:
                findings.remove(f)              # the size setting already reported the key
            else:
                f.algorithm = kb.by_canonical(f"RSA-{bits}") or params.build_rsa(bits)
    return findings


def _protocols(tokens, key, line, emit) -> None:
    allowed, removed = [], set()
    for token in tokens:
        bare = token.lstrip("+-!=<>")
        canonical = _version(bare)
        if canonical is None and "version" in key and re.fullmatch(r"1\.[0-3]", bare):
            canonical = f"TLS{bare}"
        if token.startswith(("-", "!")):
            removed.add(canonical)
        elif token.startswith(">="):            # Postfix 3.6: this version and newer
            allowed += [v for v in _ALL_TLS if canonical and v >= canonical]
        elif bare.lower() in ("all", "any"):    # Apache; OpenSSL builds no longer have SSL 3
            allowed += _ALL_TLS
        elif canonical:
            allowed.append(canonical)
    if removed - {None} and not allowed:        # only exclusions: everything else stays on
        allowed = list(_ALL_TLS)
    for canonical in allowed:
        if canonical not in removed:
            emit(canonical, line)


def _aws_policy(value: str, line: int, emit) -> None:
    """The TLS versions an AWS load-balancer policy accepts, from its documented name."""
    if "ELBSecurityPolicy" not in value:
        return
    m = re.search(r"-(TLS13|TLS|FS)-1-([0-3])", value)
    lowest = int(m.group(2)) if m else 0        # 2016-08, FS-2018-06: from TLS 1.0
    for minor in range(lowest, 4 if "TLS13" in value else 3):
        emit(f"TLS1.{minor}", line, what="AWS load-balancer policy")
    if "PQ" in value:
        emit("X25519MLKEM768", line, what="AWS load-balancer policy")


def _algorithms(tokens, kind, key, line, kb, emit) -> None:
    removed = {t.lstrip("!-").upper() for t in tokens if t[0] in "!-"}
    for token in tokens:
        if token[0] in "!-" or key.endswith("excludeciphers"):
            continue                            # disabled / removed entry
        t = token.lstrip("+^=").rstrip("!")
        low, upper = t.lower(), t.upper()
        if kind == "suites" and upper in _GRADES and (t == upper or key.startswith("smtp")):
            # an OpenSSL grade still contains RSA key transport and HMAC-SHA1 suites
            what = f"OpenSSL cipher grade {upper}"
            emit("AES", line, what=what)
            if not removed & {"RSA", "KRSA"}:
                emit("RSA", line, ("encrypt", "decrypt"), what)
            if not removed & {"SHA", "SHA1"}:
                emit("SHA-1", line, what=what)
            continue
        if t in params.JWA_TOKEN:
            for canonical in params.JWA_TOKEN[t]:
                emit(canonical, line, ("sign", "verify") if canonical == "RSA" else ())
            continue
        if low in params._CURVES:
            emit(params.build_ec(low), line)
            continue
        rsa = re.fullmatch(r"rsa(?:[_-]?|_\w*?_)(\d{4,5})(?:_\w+)?", low)
        if rsa and int(rsa.group(1)) in params.RSA_SIZES:           # RSA_3072, RSA_SIGN_PSS_2048…
            emit(params.build_rsa(int(rsa.group(1))), line, ("sign", "verify") if "sign" in low else ())
            continue
        rsa_use = params.rsa_use(t)
        if kind == "suites" and t == upper and "encrypt" in rsa_use:
            emit("RSA", line, rsa_use, f"cipher suite {t}")
        for part in t.split("-") if key in ("ike", "esp", "ah") or "proposals" in key else [t]:
            if _IKE_GROUP.match(part.lower()):
                emit(params.build_dh(int(part[4:])), line, what=f"IKE group {part}")
                continue
            for algo in _suite_algos(part.removeprefix("prf"), kb):
                functions = rsa_use if algo.canonical == "RSA" else ()
                if algo.family == "protocol":
                    continue                    # the TLS_ prefix of a suite is no version
                for canonical in params.neutralize_ec(algo):
                    emit(canonical, line, functions)
