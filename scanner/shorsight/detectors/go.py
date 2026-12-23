"""Semantic tree-sitter detector for Go.

Go crypto is **import-path driven**: ``import "crypto/sha256"`` and a guaranteed
use of the package mean SHA-256 is present. So the detector resolves the import
table (alias -> path), maps each crypto import path to its algorithm via the
knowledge base, and then *refines* from call arguments where the import path alone
is not enough:

  * ``rsa.GenerateKey(rand, 2048)``            -> RSA-2048   (size literal)
  * ``ecdsa.GenerateKey(elliptic.P384(), ...)``-> ECDSA + EC-P384
  * ``elliptic.P256()`` / ``ecdh.P256()``      -> EC-P256 / ECDH
  * ``cipher.NewGCM(block)``                   -> AES-GCM    (crypto/cipher has no
                                                  algorithm token of its own)
  * ``des.NewTripleDESCipher(...)``            -> 3DES

This mirrors the Python/JS detectors (structure from the AST, meaning from the
knowledge base) and emits a confidence level per finding.
"""
from __future__ import annotations

import re

import tree_sitter_go as tsg
from tree_sitter import Language, Parser

from ..knowledge.base import KnowledgeBase
from ..model import AssetType, Finding, Location
from . import params
from .configs import _suite_algos, _version

LANG = "go"

_PQC_PACKAGES = (
    ("crypto/mlkem", re.compile(r"(768|1024)$"), "ML-KEM-{}"),
    ("crypto/mldsa", re.compile(r"^MLDSA(44|65|87)$"), "ML-DSA-{}"),
)
_TLS_CURVES = {"CurveP256": "p256", "CurveP384": "p384", "CurveP521": "p521"}

# crypto/elliptic + crypto/ecdh curve constructors -> a curve token in params._CURVES
_ELLIPTIC_CURVE = {"P224": "secp224r1", "P256": "p256", "P384": "p384", "P521": "p521"}


def _walk(node):
    st = [node]
    while st:
        n = st.pop()
        yield n
        st.extend(n.children)


def _str(node) -> str:
    t = node.text.decode("utf-8", "replace")
    return t[1:-1] if len(t) >= 2 and t[0] in "\"'`" else t


class GoDetector:
    def __init__(self, kb: KnowledgeBase):
        self.kb = kb
        self._parser = Parser(Language(tsg.language()))

    def scan(self, path: str, source: str) -> list[Finding]:
        try:
            tree = params.parse(self._parser, source)
        except (ValueError, RuntimeError):
            return []
        lines = source.splitlines()
        findings: list[Finding] = []
        seen: set = set()

        def snip(line: int) -> str:
            return lines[line - 1].strip() if 0 < line <= len(lines) else ""

        def add(algo, line, asset, raw, evidence, conf=0.9, level="resolved",
                sink=False, library=None, functions=()):
            key = (raw, line, algo.canonical if algo else None, asset, sink)
            if key in seen:
                return
            seen.add(key)
            findings.append(Finding(
                raw=raw, asset_type=asset, algorithm=algo, library=library,
                location=Location(file=path, line=line, snippet=snip(line)),
                evidence=evidence, is_sink=sink, detector="go-treesitter",
                confidence=conf, confidence_level=level,
                metadata={"functions": list(functions)} if functions else {}))

        imports = self._import_table(tree)              # alias -> import path
        aliases = dict(imports)
        done_paths: set[str] = set()
        relevant = any(self.kb.crypto_module_for(LANG, p) for p in imports.values())

        # library presence + base algorithm(s) from each crypto import path
        for ipath in imports.values():
            if ipath in done_paths:
                continue
            done_paths.add(ipath)
            lib = self.kb.crypto_module_for(LANG, ipath)
            if lib:
                add(None, self._iline.get(ipath, 1), AssetType.LIBRARY, ipath,
                    f"imports crypto package '{ipath}'", conf=0.7, level="name-only",
                    library=lib)
                for algo in self.kb.matches_in_name(ipath):
                    add(algo, self._iline.get(ipath, 1), AssetType.ALGORITHM, ipath,
                        f"{algo.canonical} via import {ipath}", library=lib)
            if self.kb.is_sink_module(LANG, ipath):
                add(None, self._iline.get(ipath, 1), AssetType.RELATED_MATERIAL, ipath,
                    f"network package '{ipath}'", sink=True,
                    library=lib or ipath.rsplit("/", 1)[-1])

        # crypto.Hash constants (crypto.SHA256, crypto.SHA512, …) name a hash even
        # without importing crypto/sha256 — common in JWT/JOSE libraries.
        for node in _walk(tree.root_node):
            if node.type != "selector_expression":
                continue
            op = node.child_by_field_name("operand")
            fld = node.child_by_field_name("field")
            if op is None or fld is None or op.type != "identifier":
                continue
            if aliases.get(op.text.decode()) == "crypto":
                a = self.kb.normalize(fld.text.decode().replace("_", "-"))
                if a and a.primitive in ("hash", "xof"):
                    add(a, node.start_point[0] + 1, AssetType.ALGORITHM,
                        f"crypto.{fld.text.decode()}", f"{a.canonical} via crypto.{fld.text.decode()}")

        # refine from calls
        for node in _walk(tree.root_node):
            if node.type != "call_expression":
                continue
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if fn is None or fn.type != "selector_expression":
                continue
            operand = fn.child_by_field_name("operand")
            field = fn.child_by_field_name("field")
            if operand is None or field is None or operand.type != "identifier":
                continue
            pkg = operand.text.decode()
            func = field.text.decode()
            ipath = aliases.get(pkg)
            line = node.start_point[0] + 1

            # elliptic.P256() / ecdh.P256() / ecdh.X25519()
            if ipath in ("crypto/elliptic", "crypto/ecdh") and func in _ELLIPTIC_CURVE:
                self._emit_curve(_ELLIPTIC_CURVE[func], line, add,
                                 scheme="ECDH" if ipath == "crypto/ecdh" else None)
                continue
            if ipath == "crypto/ecdh" and func == "X25519":
                a = self.kb.by_canonical("X25519")
                if a:
                    add(a, line, AssetType.ALGORITHM, "ecdh.X25519",
                        "X25519 via crypto/ecdh", level="resolved")
                continue

            # rsa.GenerateKey(rand, bits)
            if ipath == "crypto/rsa" and func == "GenerateKey" and args is not None:
                bits = self._first_int(args)
                if bits:
                    r = params.build_rsa(bits)
                    add(self.kb.by_canonical(r.canonical) or r, line, AssetType.ALGORITHM,
                        f"RSA-{bits}", f"RSA-{bits} via rsa.GenerateKey", level="literal")
                continue

            # ecdsa.GenerateKey(curve, rand) -> read the curve operand
            if ipath == "crypto/ecdsa" and func == "GenerateKey" and args is not None:
                curve = self._curve_arg(args)
                if curve:
                    self._emit_curve(curve, line, add)
                continue

            # cipher.NewGCM(block) -> AES-GCM (AES is the universal block here)
            if ipath == "crypto/cipher" and func in ("NewGCM", "NewGCMWithNonceSize",
                                                     "NewGCMWithTagSize"):
                if "crypto/aes" in aliases.values():
                    a = self.kb.by_canonical("AES-GCM")
                    if a:
                        add(a, line, AssetType.ALGORITHM, "cipher.NewGCM",
                            "AES-GCM via cipher.NewGCM over an AES block", level="resolved")
                continue

            # des.NewTripleDESCipher -> 3DES
            if ipath == "crypto/des" and func == "NewTripleDESCipher":
                a = self.kb.by_canonical("3DES") or self.kb.normalize("3DES")
                if a:
                    add(a, line, AssetType.ALGORITHM, "des.NewTripleDESCipher",
                        "3DES via des.NewTripleDESCipher", level="resolved")
                continue

        self._pqc_findings(tree, aliases, add)
        self._tls_config_findings(tree, aliases, add)

        # algorithm-name string literals (e.g. go-jose's JOSE 'alg'/'enc' constants
        # 'ECDH-ES'/'A128GCMKW', or jwx's 'X448'/'Ed448' alg registry), which the
        # import paths don't reveal. Gated on either a crypto import OR >=2 distinct
        # algorithm strings in the file (so a pure constant-definition file with no
        # crypto import is still mined, but a non-crypto file is not).
        str_hits = []
        for node in _walk(tree.root_node):
            if node.type in ("interpreted_string_literal", "raw_string_literal"):
                val = _str(node)
                if val.lower() in params._CURVES or not params.is_spec(val) \
                        or params.is_compared(node):
                    continue
                for algo in self.kb.matches_in_name(val):
                    str_hits.append((algo, node.start_point[0] + 1, val))
        if relevant or len({a.canonical for a, _, _ in str_hits}) >= 2:
            for algo, line, val in str_hits:
                for canon in params.neutralize_ec(algo):
                    a = self.kb.by_canonical(canon) or algo
                    add(a, line, AssetType.ALGORITHM, val[:48],
                        f"{a.canonical} via string '{val[:32]}'")

        # if a sized RSA was determined, drop the generic "RSA" placeholder
        if any(f.algorithm and f.algorithm.name == "RSA" and f.algorithm.parameter_set
               for f in findings):
            findings = [f for f in findings
                        if not (f.algorithm and f.algorithm.canonical == "RSA")]
        return findings

    # ------------------------------------------------------------------ #
    @staticmethod
    def _members(node, aliases, ipath):
        """``(name, line)`` of everything below `node` taken from the package `ipath`:
        ``mlkem.GenerateKey768`` as well as the type ``*mlkem.DecapsulationKey768``."""
        for n in _walk(node):
            if n.type == "selector_expression":
                pkg, name = n.child_by_field_name("operand"), n.child_by_field_name("field")
            elif n.type == "qualified_type":
                pkg, name = n.child_by_field_name("package"), n.child_by_field_name("name")
            else:
                continue
            if pkg is not None and name is not None and aliases.get(pkg.text.decode()) == ipath:
                yield name.text.decode(), n.start_point[0] + 1

    def _pqc_findings(self, tree, aliases, add):
        """crypto/mlkem and crypto/mldsa carry the parameter set in the name of the function
        or type, the import path does not."""
        for ipath, pattern, canonical in _PQC_PACKAGES:
            for name, line in self._members(tree.root_node, aliases, ipath):
                m = pattern.search(name)
                algo = self.kb.by_canonical(canonical.format(m.group(1))) if m else None
                if algo:
                    symbol = f"{ipath.rsplit('/', 1)[-1]}.{name}"
                    add(algo, line, AssetType.ALGORITHM, symbol,
                        f"{algo.canonical} via {symbol}", level="literal",
                        library=self.kb.crypto_module_for(LANG, ipath))

    def _tls_config_findings(self, tree, aliases, add):
        """What a ``tls.Config`` sets: protocol versions, key-exchange groups, cipher suites.

        Read where a value is configured (a field, or a list of suites or groups), not where a
        constant is only compared or listed in a name table."""
        if "crypto/tls" not in aliases.values():
            return
        lib = self.kb.crypto_module_for(LANG, "crypto/tls")
        for node in _walk(tree.root_node):
            if node.type == "keyed_element" and len(node.named_children) == 2:
                key, value = (c.text.decode("utf-8", "replace") if i == 0 else c
                              for i, c in enumerate(node.named_children))
            elif node.type == "assignment_statement":
                left, value = node.child_by_field_name("left"), node.child_by_field_name("right")
                key = left.text.decode("utf-8", "replace").rsplit(".", 1)[-1]
            elif node.type == "composite_literal":
                kind = node.child_by_field_name("type")
                if kind is None or kind.type not in ("slice_type", "implicit_length_array_type"):
                    continue
                key, value = "list", node.child_by_field_name("body")
            else:
                continue
            if key not in ("MinVersion", "MaxVersion", "CurvePreferences", "CipherSuites", "list"):
                continue
            for name, line in self._members(value, aliases, "crypto/tls"):
                raw = f"tls.{name}"
                if key.endswith("Version"):
                    version = _version(name)
                    algo = self.kb.by_canonical(version) if version else None
                    if algo:
                        add(algo, line, AssetType.PROTOCOL, raw,
                            f"{algo.canonical} via tls.Config {key}", level="literal", library=lib)
                elif name in _TLS_CURVES:
                    self._emit_curve(_TLS_CURVES[name], line, add)
                elif name.startswith("TLS_"):
                    use = params.rsa_use(name)
                    algos = [a for a in _suite_algos(name, self.kb) if a.family != "protocol"]
                    if "encrypt" in use and not any(a.name == "RSA" for a in algos):
                        algos.append(self.kb.by_canonical("RSA"))
                    for algo in algos:
                        for canon in params.neutralize_ec(algo):
                            add(self.kb.by_canonical(canon) or algo, line, AssetType.ALGORITHM,
                                raw, f"{canon} via cipher suite {name}", level="literal",
                                library=lib, functions=use if algo.name == "RSA" else ())
                elif "MLKEM" in name or name == "X25519":
                    for algo in self.kb.matches_in_name(name):
                        add(algo, line, AssetType.ALGORITHM, raw,
                            f"{algo.canonical} via TLS group {name}", level="literal", library=lib)

    def _emit_curve(self, token: str, line: int, add, scheme=None):
        ec = params.build_ec(token, primitive="key-agree", name="EC")
        a = self.kb.by_canonical(ec.canonical) or ec
        add(a, line, AssetType.ALGORITHM, ec.canonical,
            f"{ec.canonical} elliptic curve", level="literal")
        if scheme:
            s = self.kb.by_canonical(scheme)
            if s:
                add(s, line, AssetType.ALGORITHM, scheme, f"{scheme} key agreement",
                    level="resolved")

    def _curve_arg(self, args):
        """Find an elliptic.PXXX() curve constructor among call arguments."""
        for n in _walk(args):
            if n.type == "selector_expression":
                field = n.child_by_field_name("field")
                if field is not None and field.text.decode() in _ELLIPTIC_CURVE:
                    return _ELLIPTIC_CURVE[field.text.decode()]
        return None

    @staticmethod
    def _first_int(args):
        for n in _walk(args):
            if n.type == "int_literal":
                try:
                    return int(n.text.decode().rstrip("uUlL_"), 0)
                except ValueError:
                    return None
        return None

    def _import_table(self, tree) -> dict[str, str]:
        """Map each package alias to its import path (default alias = last segment)."""
        table: dict[str, str] = {}
        self._iline: dict[str, int] = {}
        for n in _walk(tree.root_node):
            if n.type != "import_spec":
                continue
            path_node = next((c for c in n.children
                              if c.type == "interpreted_string_literal"), None)
            if path_node is None:
                continue
            ipath = _str(path_node)
            alias_node = n.child_by_field_name("name")
            if alias_node is not None and alias_node.type == "package_identifier":
                alias = alias_node.text.decode()
            else:
                alias = ipath.rsplit("/", 1)[-1]
            if alias not in ("_", "."):
                table[alias] = ipath
            self._iline[ipath] = n.start_point[0] + 1
        return table
