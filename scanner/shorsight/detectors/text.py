"""Heuristic detector for languages without a dedicated one: Kotlin, Scala, Groovy, Swift,
Objective-C, Ruby, Dart, Elixir, Perl, PowerShell, Visual Basic and SQL.

It reads the source as text: a file is relevant if it names a crypto API, and in a relevant
file every algorithm-shaped string and dotted name goes through the same name matching as in
the other detectors. There is no import resolution, so all findings are graded
``name-only`` and the coverage report lists these languages as *heuristic*. That is less than
a parser gives, but far more than reporting nothing.
"""
from __future__ import annotations

import re

from ..knowledge.base import KnowledgeBase
from ..model import AssetType, Finding, Location
from . import params

# language id -> (file extensions, line-comment marker)
TEXT_LANGUAGES = {
    "kotlin": ((".kt", ".kts"), "//"), "scala": ((".scala", ".sc"), "//"),
    "groovy": ((".groovy",), "//"), "swift": ((".swift",), "//"),
    "objective-c": ((".m", ".mm"), "//"), "dart": ((".dart",), "//"),
    "ruby": ((".rb",), "#"), "elixir": ((".ex", ".exs"), "#"), "perl": ((".pl", ".pm"), "#"),
    "powershell": ((".ps1", ".psm1"), "#"), "visual-basic": ((".vb",), "'"),
    "sql": ((".sql",), "--"),
}
# an API that does cryptography; a bare algorithm name alone does not make a file relevant
_RELEVANT = re.compile(
    r"java\.security|javax\.crypto|bouncycastle|tink|CryptoKit|CommonCrypto|\bSecKey|kSecAttr"
    r"|openssl|sodium|\bnacl\b|rbnacl|\bDigest::|\bbcrypt\b|package:(?:crypto|pointycastle|"
    r"cryptography|encrypt)|:crypto\b|\bCrypt(?:::|o\b)|hashlib|Security\.Cryptography"
    r"|\b(?:digest|hashbytes|hmac|gen_salt|pgp_sym_\w+|aes_(?:en|de)crypt|encryptbykey"
    r"|md5|sha1|sha2)\s*\(|\b(?:jwt|jose)\b", re.IGNORECASE)
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_STRING = re.compile(r"\"((?:[^\"\\\n]|\\.)*)\"|'((?:[^'\\\n]|\\.)*)'")
_NAME = re.compile(r"[A-Za-z_]\w*(?:(?:\.|::)[A-Za-z_]\w*)*")
_COMPARED = re.compile(r"(?:[!=]=|\.(?:equals|startsWith|contains|hasPrefix)\(|\beq|\bne)\s*$",
                       re.IGNORECASE)
_SIZE = re.compile(r"\b(\d{3,5})\b")
_SIZE_CONTEXT = re.compile(r"rsa|init|keysize|key_size|generate|\.new", re.IGNORECASE)


class TextDetector:
    def __init__(self, lang: str, kb: KnowledgeBase):
        self.lang = lang
        self.kb = kb

    def scan(self, path: str, source: str) -> list[Finding]:
        marker = TEXT_LANGUAGES.get(self.lang, ((), "#"))[1]
        text = _BLOCK_COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), source)
        if not _RELEVANT.search(text):
            return []
        findings: list[Finding] = []
        seen: set = set()
        sizes: list[tuple[int, int]] = []

        def add(canon, line: int, raw: str) -> None:
            algo = self.kb.by_canonical(canon) if isinstance(canon, str) else canon
            if algo is None or (algo.canonical, line) in seen:
                return
            seen.add((algo.canonical, line))
            findings.append(Finding(
                raw=raw[:48], algorithm=algo,
                asset_type=(AssetType.PROTOCOL if algo.family == "protocol"
                            else AssetType.ALGORITHM),
                location=Location(file=path, line=line, snippet=snippet),
                evidence=f"{algo.canonical} via '{raw[:32]}'", detector=f"{self.lang}-text",
                confidence=0.6, confidence_level="name-only"))

        def mine(name: str, line: int, quoted: bool = False) -> None:
            if name in params.JWA_TOKEN:
                for canon in params.JWA_TOKEN[name]:
                    add(canon, line, name)
                return
            low = name.lower()
            if low in params._CURVES:
                add(params.build_ec(low).canonical, line, name)
                return
            if low.startswith("curve25519.signing"):        # CryptoKit: Ed25519, not X25519
                add("Ed25519", line, name)
                return
            for algo in self.kb.matches_in_name(name):
                if algo.family == "protocol" and not quoted:
                    continue                    # TLSRecord, TlsException: a class, not a version
                for canon in params.neutralize_ec(algo):
                    add(canon, line, name)

        for i, raw in enumerate(text.splitlines(), 1):
            snippet = raw.strip()[:200]
            code = raw.lstrip()
            if code.startswith((marker, "*")) or re.match(r"(?:import|require|use|package)\b", code):
                continue
            for m in _STRING.finditer(raw):
                value = m.group(1) if m.group(1) is not None else m.group(2)
                if value and len(value) <= 48 and params.is_spec(value) \
                        and not _COMPARED.search(raw[:m.start()]):
                    mine(value.rpartition("=")[2], i, True)     # 'cipher-algo=aes256'
            bare = _STRING.sub('""', raw)
            for m in _NAME.finditer(bare.split(f" {marker}")[0]):
                name = m.group()
                # a plain lowercase word is a variable unless it is called or qualified
                called = bare[m.end():m.end() + 1] == "("
                if called or "." in name or "::" in name or name[:1].isupper():
                    mine(name, i)
            if _SIZE_CONTEXT.search(bare):
                sizes += [(int(n), i) for n in _SIZE.findall(bare) if int(n) in params.RSA_SIZES]

        # an RSA key whose size stands on the same or a neighbouring line
        for f in findings:
            if f.algorithm.canonical == "RSA":
                near = [(abs(line - f.location.line), bits) for bits, line in sizes
                        if abs(line - f.location.line) <= 3]
                if near:
                    sized = params.build_rsa(min(near)[1])
                    f.algorithm = self.kb.by_canonical(sized.canonical) or sized
        return findings
