"""Cryptography in command lines: ``openssl``, ``ssh-keygen``, ``keytool``, ``gpg``, checksums.

Keys and certificates are often made by one line in a shell script, a Dockerfile, a Makefile
or a CI pipeline. That line fixes algorithm and key size just as source code would.
"""
from __future__ import annotations

import re

from ..knowledge.base import KnowledgeBase
from . import params

COMMAND_EXTENSIONS = {".sh", ".bash", ".zsh", ".ksh", ".dockerfile", ".mk"}
COMMAND_NAMES = {"dockerfile", "containerfile", "makefile", "jenkinsfile"}

_OPENSSL = re.compile(r"\bopenssl\s+(genrsa|genpkey|req|x509|ca|dgst|enc|ecparam|dhparam|pkcs12|cms"
                      r"|smime|rsa|ec|pkcs8|s_client|s_server|kdf|mac)\b(.*)")
_KEYGEN = re.compile(r"\bssh-keygen\b(.*)")
_KEYTOOL = re.compile(r"\bkeytool\b(.*)")
_CHECKSUM = re.compile(r"(?:^|[\s;|&(`])(md5|sha1|sha224|sha256|sha384|sha512|b2)sum\b")
_GPG = re.compile(r"--(?:cipher|digest|s2k-digest|s2k-cipher|cert-digest)-algo[ =](\S+)")
_TLS_FLAG = re.compile(r"\bcurl\b.*\s--?(tlsv1(?:\.[0-3])?|sslv[23])\b|\s-(tls1(?:_[123])?|ssl3)\b")
_ASSIGN = re.compile(r"^\s*(?:export\s+|ARG\s+|ENV\s+)?([A-Za-z_]\w*)\s*[:?]?=\s*[\"']?([\w.-]+)[\"']?\s*$")
_VARIABLE = re.compile(r"\$[({]?(\w+)[)}]?")
_END = re.compile(r"\s*(?:&&|\|\||[;|])\s*")
_PROGRAM = re.compile(r"openssl|ssh-keygen|keytool|curl|gpg|(?:md5|sha\d+|b2)sum")
_KEY_USE = {"req", "x509", "ca", "dgst", "cms", "smime"}


def _option(args: str, *names: str) -> str:
    m = re.search(r"(?:^|\s)-{1,2}(?:" + "|".join(names) + r")[ =]+[\"']?([\w.:-]+)", args)
    return m.group(1) if m else ""


def _key(kind: str, size: str, kb: KnowledgeBase) -> list:
    """``rsa`` + ``2048``, ``ec``, ``ecdsa`` + ``384``, ``ed25519``, ``mldsa65`` -> algorithms."""
    low = kind.lower()
    if low in ("rsa", "rsa-pss"):
        return [params.build_rsa(int(size) if size.isdigit() else None)]
    if low in ("ec", "ecdsa"):
        curve = f"p{size}" if f"p{size}" in params._CURVES else ""
        return [a for a in (kb.by_canonical("ECDSA"),
                            params.build_ec(curve) if curve else None) if a]
    found = kb.normalize(kind)
    return [found] if found else []


def scan_commands(lines, raw_lines, kb: KnowledgeBase, version, emit) -> None:
    """Report every algorithm a command line fixes, as ``emit(algo, line, functions)``.

    `lines` are (number, text) pairs with continuations already joined; `raw_lines` are the
    lines as written, to point at the command inside a long ``RUN a && \\ b``; `version`
    maps a TLS spelling to its canonical name."""
    values: dict[str, str | None] = {}
    for _, text in lines:
        m = _ASSIGN.match(text)
        if m:
            values[m.group(1)] = m.group(2) if values.get(m.group(1), m.group(2)) == m.group(2) else None

    for first, text in lines:
        if not _PROGRAM.search(text):
            continue
        for command in _END.split(text):
            start = command.strip()[:20]
            line = next((n for n in range(first, min(first + 200, len(raw_lines) + 1))
                         if start in raw_lines[n - 1]), first)
            command = _VARIABLE.sub(lambda m: values.get(m.group(1)) or m.group(), command)
            m = _OPENSSL.search(command)
            if m:
                _openssl(m.group(1), m.group(2), line, kb, emit)
            m = _KEYGEN.search(command)
            if m and _option(m.group(1), "t"):
                for algo in _key(_option(m.group(1), "t").removesuffix("-sk"),
                                 _option(m.group(1), "b"), kb):
                    emit(algo, line, ("sign", "verify"))
            m = _KEYTOOL.search(command)
            if m:
                args = m.group(1)
                if _option(args, "keyalg"):
                    for algo in _key(_option(args, "keyalg"), _option(args, "keysize"), kb):
                        emit(algo, line, ())
                for algo in kb.matches_in_name(_option(args, "sigalg")):
                    if algo.name not in ("RSA", "ECDSA"):        # the key is reported above
                        emit(algo, line, ())
            for m in _CHECKSUM.finditer(command):
                emit(kb.normalize({"b2": "blake2b"}.get(m.group(1), m.group(1))), line, ("digest",))
            for m in _GPG.finditer(command):
                emit(kb.normalize(m.group(1)), line, ())
            m = _TLS_FLAG.search(command)
            if m and re.search(r"\b(?:curl|openssl)\b", command):
                canonical = version((m.group(1) or m.group(2)).lower())
                emit(kb.by_canonical(canonical) if canonical else None, line, ())


def _openssl(sub: str, args: str, line: int, kb: KnowledgeBase, emit) -> None:
    signs = ("sign", "verify") if sub in _KEY_USE else ()
    if sub == "genrsa":
        size = re.search(r"\s(\d{3,5})\s*$", args) or re.search(r"\s(\d{3,5})\b", args)
        emit(params.build_rsa(int(size.group(1)) if size else None), line, signs)
    elif sub == "dhparam":
        size = re.search(r"\s(\d{3,5})\b", args)
        emit(params.build_dh(int(size.group(1)) if size else None), line, ())
    kind = _option(args, "newkey", "algorithm")
    if kind:
        name, _, size = kind.partition(":")
        size = size or _option(args.replace("rsa_keygen_bits:", ""), "pkeyopt")
        for algo in _key(name, size, kb):
            emit(algo, line, signs)
    for curve in re.findall(r"(?:ec_paramgen_curve:|-name\s+)([\w-]+)", args):
        if curve.lower() in params._CURVES:
            emit(params.build_ec(curve.lower()), line, signs)
    # digests and ciphers are flags of their own: -sha256, -aes-256-cbc, -des3
    for flag in re.findall(r"(?:^|\s)-([a-z][\w-]+)", args):
        algo = kb.normalize(flag)
        if algo and algo.primitive in ("hash", "block-cipher", "stream-cipher", "ae"):
            emit(algo, line, ())
