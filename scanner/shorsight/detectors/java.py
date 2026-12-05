"""Semantic tree-sitter detector for Java (JCA/JCE + BouncyCastle).

Java names its algorithms as **strings passed to ``getInstance``**
(``Cipher.getInstance("AES/GCM/NoPadding")``, ``Signature.getInstance("SHA256withRSA")``)
or as **class names** (BouncyCastle ``new SHA256Digest()``, ``new AESEngine()``).
The detector resolves those two high-signal sites — not every string in the file —
and refines key size (``initialize(2048)``) and curve
(``new ECGenParameterSpec("secp256r1")``):

  * ``MessageDigest.getInstance("SHA-256")``        -> SHA-256          (literal)
  * ``Cipher.getInstance("AES/GCM/NoPadding")``     -> AES-GCM          (literal)
  * ``Signature.getInstance("SHA256withRSA")``      -> SHA-256 + RSA    (literal)
  * ``KeyPairGenerator.getInstance("RSA")`` + ``.initialize(2048)`` -> RSA-2048
  * ``new ECGenParameterSpec("secp256r1")``         -> EC-P256
  * ``new GCMBlockCipher(new AESEngine())``         -> AES-GCM + AES    (BouncyCastle)
"""
from __future__ import annotations

import re

import tree_sitter_java as tsj
from tree_sitter import Language, Parser

from ..knowledge.base import KnowledgeBase
from ..model import AssetType, Finding, Location
from . import params
from .owner import LibraryOwner

LANG = "java"
_RSA_SIZES = {512, 768, 1024, 1536, 2048, 3072, 4096, 7680, 8192, 15360, 16384}
# JWA (RFC 7518) identifiers a JOSE library carries as strings (jjwt uses 'HS384',
# not 'HmacSHA384'); each decomposes into the primitives it entails.
_JWA_TOKEN = {
    "HS256": ("HMAC", "SHA-256"), "HS384": ("HMAC", "SHA-384"), "HS512": ("HMAC", "SHA-512"),
    "RS256": ("RSA", "SHA-256"), "RS384": ("RSA", "SHA-384"), "RS512": ("RSA", "SHA-512"),
    "PS256": ("RSA", "SHA-256"), "PS384": ("RSA", "SHA-384"), "PS512": ("RSA", "SHA-512"),
    "ES256": ("ECDSA", "SHA-256"), "ES384": ("ECDSA", "SHA-384"), "ES512": ("ECDSA", "SHA-512"),
}
_SIZE_METHODS = {"initialize", "init", "setkeysize", "keysize"}
# getInstance("EC")/("ECDSA") name a key pair generator that is, in practice, ECDSA
_EC_KEY_ALGS = {"ec", "ecdsa"}


def _walk(node):
    st = [node]
    while st:
        n = st.pop()
        yield n
        st.extend(n.children)


def _str_lits(node):
    """Yield the unquoted value of every string_literal under `node`."""
    for n in _walk(node):
        if n.type == "string_literal":
            yield n.text.decode("utf-8", "replace").strip('"')


class JavaDetector:
    def __init__(self, kb: KnowledgeBase):
        self.kb = kb
        self._parser = Parser(Language(tsj.language()))

    def scan(self, path: str, source: str) -> list[Finding]:
        try:
            tree = self._parser.parse(source.encode("utf-8", "replace"))
        except (ValueError, RuntimeError):
            return []
        lines = source.splitlines()
        findings: list[Finding] = []
        seen: set = set()

        def snip(line: int) -> str:
            return lines[line - 1].strip() if 0 < line <= len(lines) else ""

        owner = LibraryOwner()

        def add(algo, line, asset, raw, evidence, conf=0.9, level="literal",
                sink=False, library=None, hint=None):
            key = (raw, line, algo.canonical if algo else None, asset, sink)
            if key in seen:
                return
            seen.add(key)
            if library is None and algo is not None:
                library = owner.resolve(hint)      # the package that provides this algorithm
            findings.append(Finding(
                raw=raw, asset_type=asset, algorithm=algo, library=library,
                location=Location(file=path, line=line, snippet=snip(line)),
                evidence=evidence, is_sink=sink, detector="java-treesitter",
                confidence=conf, confidence_level=level))

        # ---- imports: relevance gate + libraries + sinks
        relevant = False
        for n in _walk(tree.root_node):
            if n.type != "import_declaration":
                continue
            mod = re.sub(r"^import\s+(static\s+)?", "",
                         n.text.decode("utf-8", "replace")).rstrip(";").strip()
            lib = self.kb.crypto_module_for(LANG, mod)
            if lib:
                relevant = True
                owner.add(lib)
                add(None, n.start_point[0] + 1, AssetType.LIBRARY, mod,
                    f"imports crypto package '{mod}'", conf=0.7, level="name-only", library=lib)
            if self.kb.is_sink_module(LANG, mod):
                add(None, n.start_point[0] + 1, AssetType.RELATED_MATERIAL, mod,
                    f"network package '{mod}'", sink=True, level="name-only",
                    library=lib or mod)
        if not relevant:
            # a file with no crypto import can still BE crypto if it declares a class
            # named after an algorithm (a from-scratch implementation, e.g. Blake2b).
            for n in _walk(tree.root_node):
                if n.type in ("class_declaration", "interface_declaration",
                              "enum_declaration", "record_declaration"):
                    nm = n.child_by_field_name("name")
                    if nm is not None and self.kb.matches_in_name(nm.text.decode()):
                        relevant = True
                        break
        if not relevant:
            return findings

        size_hits: list[tuple[int, int]] = []      # (bits, line) from initialize(N)
        for node in _walk(tree.root_node):
            if node.type == "method_invocation":
                self._handle_invocation(node, add, size_hits)
            elif node.type == "object_creation_expression":
                self._handle_creation(node, add)
            elif node.type == "string_literal":
                # JCA algorithm strings ("SHA256withRSA", "AES/GCM/NoPadding") often
                # reach getInstance through a variable/field/constant; in a
                # crypto-relevant file, mine every string-literal spec. matches_in_name
                # only returns crypto algorithms, so non-crypto strings are ignored.
                self._emit_spec(node.text.decode("utf-8", "replace").strip('"'),
                                node.start_point[0] + 1, add, level="resolved")
            elif node.type in ("identifier", "type_identifier"):
                # algorithm carried as an enum/type, not a string (Curve.X25519, the
                # PBKDF2 / Ed25519Signer classes). Require a type/constant-style name
                # (UpperCamel/UPPER) — a lowercase plain identifier is usually a
                # variable (e.g. `Signature dsa = …` is an ECDSA object, not DSA).
                txt = node.text.decode("utf-8", "replace")
                if node.type != "type_identifier" and not txt[:1].isupper():
                    continue
                if txt.lower().replace("_", "-") in params._CURVES:    # Curve.P_384 enum
                    self._emit_curve(txt.lower().replace("_", "-"), node.start_point[0] + 1, add)
                    continue
                # type names (Blake2b, Ed25519Signer) may carry the algorithm as a
                # component; a plain identifier must match *exactly* (so the bcrypt-
                # internal constant BLOWFISH_NUM_ROUNDS is not read as Blowfish).
                if node.type == "type_identifier":
                    algos = self.kb.matches_in_name(txt)
                else:
                    exact = self.kb.normalize(txt)
                    algos = [exact] if exact else []
                for algo in algos:
                    for canon in params.neutralize_ec(algo):
                        a = self.kb.by_canonical(canon) or algo
                        add(a, node.start_point[0] + 1, AssetType.ALGORITHM, txt[:48],
                            f"{a.canonical} via {txt[:32]}", level="name-only", conf=0.7)

        self._refine_rsa_size(findings, size_hits, add)
        if any(f.algorithm and f.algorithm.name == "RSA" and f.algorithm.parameter_set
               for f in findings):
            findings = [f for f in findings
                        if not (f.algorithm and f.algorithm.canonical == "RSA")]
        return findings

    # ------------------------------------------------------------------ #
    def _handle_invocation(self, node, add, size_hits):
        name = node.child_by_field_name("name")
        args = node.child_by_field_name("arguments")
        if name is None:
            return
        mname = name.text.decode()
        line = node.start_point[0] + 1

        if mname == "getInstance" and args is not None:
            for val in _str_lits(args):
                self._emit_spec(val, line, add)
        elif mname.lower() in _SIZE_METHODS and args is not None:
            for n in _walk(args):
                if "integer" in n.type or n.type == "decimal_integer_literal":
                    try:
                        bits = int(re.sub(r"[lL_]+$", "", n.text.decode()))
                    except ValueError:
                        continue
                    if bits in _RSA_SIZES:
                        size_hits.append((bits, line))

    def _handle_creation(self, node, add):
        typ = node.child_by_field_name("type")
        args = node.child_by_field_name("arguments")
        if typ is None:
            return
        tname = typ.text.decode()
        line = node.start_point[0] + 1
        short = tname.rsplit(".", 1)[-1]
        # ECGenParameterSpec("secp256r1") / ECNamedCurveGenParameterSpec("...") -> curve
        if "ParameterSpec" in short and args is not None:
            for val in _str_lits(args):
                if val.lower() in params._CURVES:
                    self._emit_curve(val.lower(), line, add)
            return
        for algo in self.kb.matches_in_name(short):
            add(algo, line, AssetType.ALGORITHM, short,
                f"{algo.canonical} via new {short}(...)", level="resolved")

    def _emit_spec(self, spec: str, line: int, add, level: str = "literal"):
        """A JCA algorithm string ("AES/GCM/NoPadding", "SHA256withRSA") -> its algorithm(s)."""
        s = spec.strip()
        if not s:
            return
        if s.upper() in _JWA_TOKEN:                   # JOSE token 'HS384' -> HMAC + SHA-384
            for canon in _JWA_TOKEN[s.upper()]:
                a = self.kb.by_canonical(canon)
                if a:
                    add(a, line, AssetType.ALGORITHM, spec, f"{a.canonical} via JWA '{spec}'",
                        level="resolved")
            return
        if s.lower() in _EC_KEY_ALGS:                 # "EC"/"ECDSA" key pair generator
            a = self.kb.by_canonical("ECDSA")
            if a:
                add(a, line, AssetType.ALGORITHM, spec, f"ECDSA via getInstance(\"{spec}\")", level=level)
            return
        if s.lower() in params._CURVES:
            self._emit_curve(s.lower(), line, add)
            return
        matched = self.kb.matches_in_name(s)
        for algo in matched:
            for canon in params.neutralize_ec(algo):
                a = self.kb.by_canonical(canon) or algo
                add(a, line, AssetType.ALGORITHM, spec,
                    f"{a.canonical} via '{spec[:32]}'", level=level)
        if not matched:
            a = self.kb.normalize(s)
            if a:
                add(a, line, AssetType.ALGORITHM, spec, f"{a.canonical} via '{spec[:32]}'", level=level)

    def _emit_curve(self, token: str, line: int, add):
        ec = params.build_ec(token, primitive="key-agree", name="EC")
        a = self.kb.by_canonical(ec.canonical) or ec
        add(a, line, AssetType.ALGORITHM, ec.canonical, f"{ec.canonical} elliptic curve")

    def _refine_rsa_size(self, findings, size_hits, add):
        has_generic_rsa = any(f.algorithm and f.algorithm.canonical == "RSA" for f in findings)
        has_sized_rsa = any(f.algorithm and f.algorithm.name == "RSA" and f.algorithm.parameter_set
                            for f in findings)
        other_asym = any(f.algorithm and f.algorithm.family == "asymmetric"
                         and f.algorithm.name != "RSA" for f in findings)
        if has_generic_rsa and not has_sized_rsa and not other_asym:
            for bits, line in size_hits:
                r = params.build_rsa(bits)
                add(self.kb.by_canonical(r.canonical) or r, line, AssetType.ALGORITHM,
                    f"RSA-{bits}", f"RSA-{bits} (key size from initialize({bits}))",
                    level="literal")
