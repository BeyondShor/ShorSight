"""Semantic tree-sitter detector for C# (.NET BCL `System.Security.Cryptography` + BouncyCastle).

.NET names its algorithms as **types** — `Aes.Create()`, `new RSACryptoServiceProvider(2048)`,
`SHA256.Create()`, `new HMACSHA512(key)`, `ECDsa.Create(ECCurve.NamedCurves.nistP384)`,
`new Rfc2898DeriveBytes(pw, salt, 100000, HashAlgorithmName.SHA256)` — and occasionally as
factory strings (`CryptoConfig.CreateFromName("SHA256")`). The detector mines PascalCase type
identifiers (the algorithm sits in the type name) plus algorithm strings, refines an RSA key size
from a constructor/`Create` literal, and resolves curve members (`nistP384` -> EC-P384) — all gated
on the file actually `using` a known crypto namespace (or declaring an algorithm-named type).
"""
from __future__ import annotations

import re

import tree_sitter_c_sharp as tsc
from tree_sitter import Language, Parser

from ..knowledge.base import KnowledgeBase
from ..model import AssetType, Finding, Location
from . import params
from .owner import LibraryOwner

LANG = "csharp"
_RSA_SIZES = {512, 768, 1024, 1536, 2048, 3072, 4096, 7680, 8192, 15360, 16384}
# JWA (RFC 7518) identifiers a JOSE/JWT library carries as strings (jose-jwt uses 'RS256').
_JWA_TOKEN = {
    "HS256": ("HMAC", "SHA-256"), "HS384": ("HMAC", "SHA-384"), "HS512": ("HMAC", "SHA-512"),
    "RS256": ("RSA", "SHA-256"), "RS384": ("RSA", "SHA-384"), "RS512": ("RSA", "SHA-512"),
    "PS256": ("RSA", "SHA-256"), "PS384": ("RSA", "SHA-384"), "PS512": ("RSA", "SHA-512"),
    "ES256": ("ECDSA", "SHA-256"), "ES384": ("ECDSA", "SHA-384"), "ES512": ("ECDSA", "SHA-512"),
}


def _walk(node):
    st = [node]
    while st:
        n = st.pop()
        yield n
        st.extend(n.children)


class CSharpDetector:
    def __init__(self, kb: KnowledgeBase):
        self.kb = kb
        self._parser = Parser(Language(tsc.language()))

    def scan(self, path: str, source: str) -> list[Finding]:
        try:
            tree = self._parser.parse(source.encode("utf-8", "replace"))
        except (ValueError, RuntimeError):
            return []
        lines = source.splitlines()
        findings: list[Finding] = []
        seen: set = set()

        state = {"bcrypt_lib": False}      # set in the relevance pass below
        owner = LibraryOwner()

        def snip(line: int) -> str:
            return lines[line - 1].strip() if 0 < line <= len(lines) else ""

        def add(canon, line, raw, evidence, level="resolved", asset=AssetType.ALGORITHM,
                sink=False, library=None, conf=0.85, hint=None):
            algo = self.kb.by_canonical(canon) if isinstance(canon, str) else canon
            key = (raw, line, algo.canonical if algo else None, asset, sink)
            if key in seen:
                return
            seen.add(key)
            if library is None and algo is not None:
                library = owner.resolve(hint)      # the package that provides this algorithm
            findings.append(Finding(
                raw=raw, asset_type=asset, algorithm=algo, library=library,
                location=Location(file=path, line=line, snippet=snip(line)),
                evidence=evidence, is_sink=sink, detector="csharp-treesitter",
                confidence=conf, confidence_level=level))

        def emit_curve(token, line, level="resolved"):
            ec = params.build_ec(token, primitive="key-agree", name="EC")
            add(self.kb.by_canonical(ec.canonical) or ec, line, token[:48],
                f"EC curve '{token[:24]}'", level=level)

        def emit_name(text, line, level):
            low = text.lower()
            # .NET KDF / DH / curve type names the knowledge base doesn't spell out
            if "rfc2898derivebytes" in low:                 # Rfc2898DeriveBytes == PBKDF2
                add("PBKDF2", line, text[:48], f"PBKDF2 via {text[:32]}", level=level)
                return
            if "diffiehellman" in low:                      # ECDiffieHellman(Cng) == ECDH
                add("ECDH", line, text[:48], f"ECDH via {text[:32]}", level=level)
                return
            cur = low.removeprefix("nist")   # nistP384 -> p384
            if cur in params._CURVES or low in params._CURVES:
                emit_curve(cur if cur in params._CURVES else low, line, level)
                return
            if low.startswith("hmac") and len(low) > 4:     # HMACSHA512 -> HMAC + SHA-512
                add("HMAC", line, text[:48], f"HMAC via {text[:32]}", level=level)
                ha = self.kb.normalize(low[4:])
                if ha:
                    add(ha, line, text[:48], f"{ha.canonical} via {text[:32]}", level=level)
                return
            cans = []
            for algo in self.kb.matches_in_name(text):
                cans.extend(params.neutralize_ec(algo))
            if "DH" in cans and (re.search(r"Dh[A-Z0-9]", text)
                                 or any(c.startswith("EC-") or c in ("ECDSA", "ECDH")
                                        for c in cans)):
                cans = [c for c in cans if c != "DH"]
            # Windows CNG reuses the `BCrypt`/`BCRYPT_`/`NCrypt` prefix (bcrypt.dll =
            # "Cryptography Next Generation", *not* the bcrypt password hash). Only a
            # lowercase `bcrypt` token or a BCrypt.Net reference is the real algorithm.
            if "bcrypt" in cans and text != "bcrypt" and not state["bcrypt_lib"]:
                cans = [c for c in cans if c != "bcrypt"]
            for c in cans:
                add(c, line, text[:48], f"{c} via {text[:32]}", level=level)

        def emit_spec(spec, line, level="literal"):
            s = spec.strip()
            if not s or " " in s or len(s) > 40:            # skip prose / free text
                return
            if s.upper() in _JWA_TOKEN:
                for canon in _JWA_TOKEN[s.upper()]:
                    add(canon, line, spec, f"{canon} via JWA '{spec}'", level="resolved")
                return
            emit_name(s, line, level)

        # ---- relevance: a `using` of a crypto namespace (or an algorithm-named type decl)
        relevant = False
        for n in _walk(tree.root_node):
            if n.type == "using_directive":
                mod = re.sub(r"^using\s+(static\s+)?", "",
                             n.text.decode("utf-8", "replace")).rstrip(";").strip()
                if re.search(r"\bbcrypt\.net\b", mod, re.IGNORECASE):
                    state["bcrypt_lib"] = True
                lib = self.kb.crypto_module_for(LANG, mod)
                owner.add(lib)
                if lib:
                    relevant = True
                    add(None, n.start_point[0] + 1, mod[:60], f"using crypto namespace '{mod}'",
                        level="name-only", asset=AssetType.LIBRARY, library=lib, conf=0.7)
                if self.kb.is_sink_module(LANG, mod):
                    add(None, n.start_point[0] + 1, mod[:60], f"network namespace '{mod}'",
                        sink=True, level="name-only", asset=AssetType.RELATED_MATERIAL,
                        library=lib or mod)
        if not relevant:
            for n in _walk(tree.root_node):
                if n.type in ("class_declaration", "struct_declaration", "interface_declaration",
                              "enum_declaration", "record_declaration"):
                    nm = n.child_by_field_name("name")
                    if nm is not None and self.kb.matches_in_name(nm.text.decode()):
                        relevant = True
                        break
        if not relevant:
            return findings

        # ---- type identifiers + algorithm strings + key sizes
        for n in _walk(tree.root_node):
            if n.type == "identifier":
                txt = n.text.decode("utf-8", "replace")
                low = txt.lower()
                cur = low.removeprefix("nist")
                if txt[:1].isupper() or cur in params._CURVES or low in params._CURVES:
                    emit_name(txt, n.start_point[0] + 1, "name-only")
            elif n.type in ("string_literal", "verbatim_string_literal", "raw_string_literal"):
                emit_spec(n.text.decode("utf-8", "replace").strip('"@'),
                          n.start_point[0] + 1, level="resolved")
            elif n.type == "object_creation_expression" or n.type == "invocation_expression":
                self._rsa_size(n, add)

        self._dedup_sized(findings)
        return findings

    def _rsa_size(self, node, add):
        """`new RSACryptoServiceProvider(2048)` / `RSA.Create(3072)` -> RSA-N."""
        text = node.text.decode("utf-8", "replace")
        if "RSA" not in text and "Rsa" not in text:
            return
        args = node.child_by_field_name("arguments")
        if args is None:
            return
        line = node.start_point[0] + 1
        for a in _walk(args):
            if a.type == "integer_literal":
                m = re.match(r"(\d+)", a.text.decode())
                bits = int(m.group(1)) if m else 0
                if bits in _RSA_SIZES:
                    r = params.build_rsa(bits)
                    add(self.kb.by_canonical(r.canonical) or r, line, f"RSA-{bits}",
                        f"RSA-{bits} via {text[:32]}", level="literal")

    @staticmethod
    def _dedup_sized(findings):
        names = {f.algorithm.canonical for f in findings if f.algorithm}
        drop = set()
        if any(c.startswith("RSA-") for c in names):
            drop.add("RSA")
        if any(c.startswith("AES-") and c.endswith("-GCM") and c != "AES-GCM" for c in names):
            drop.add("AES-GCM")
        if any(c.startswith("AES-") for c in names):
            drop.add("AES")
        findings[:] = [f for f in findings
                       if not (f.algorithm and f.algorithm.canonical in drop)]
