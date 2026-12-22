"""Generic tree-sitter detector for Java, Go, C, C++, C# and Rust.

These languages share a detection recipe that the algorithm DB makes uniform:

  1. Determine *crypto-relevance*: does the file import/include a known crypto
     module/package? (cuts false positives — only such files are mined.)
  2. In a relevant file, run `kb.matches_in_name` over every string literal and
     every identifier. That one routine recognizes the algorithm whether it sits
     in a JCA/.NET string (``"AES/GCM/NoPadding"``), a Go import path
     (``crypto/sha256``), an OpenSSL function (``EVP_aes_256_gcm``), a C++/C#
     class (``CryptoPP::SHA256``, ``AesGcm``) or a Rust type (``Aes256Gcm``).
  3. Imports of known network modules become sinks.

So one class + per-language node-type config covers all six languages.
"""
from __future__ import annotations

import importlib
import re

from tree_sitter import Language, Parser

from ..knowledge.base import KnowledgeBase
from ..model import AssetType, Finding, Location
from . import params
from .owner import LibraryOwner

_CALL_TYPES = {"call_expression", "method_invocation", "invocation_expression",
               "object_creation_expression", "macro_invocation"}
_INIT_NAMES = ("initialize", "init", "generatekeypair", "keysize", "setkeysize")

# language id -> (grammar module, string-literal node types)
GRAMMARS = {
    "java":   ("tree_sitter_java", {"string_literal"}),
    "go":     ("tree_sitter_go", {"interpreted_string_literal", "raw_string_literal"}),
    "c":      ("tree_sitter_c", {"string_literal"}),
    "cpp":    ("tree_sitter_cpp", {"string_literal"}),
    "csharp": ("tree_sitter_c_sharp", {"string_literal", "verbatim_string_literal", "raw_string_literal"}),
    "rust":   ("tree_sitter_rust", {"string_literal", "raw_string_literal"}),
}

_IMPORT_TYPES = {"import_declaration", "import_spec", "preproc_include",
                 "using_directive", "use_declaration"}
_NAME_TYPES = {"identifier", "type_identifier", "field_identifier", "scoped_identifier",
               "qualified_identifier", "namespace_identifier", "scoped_type_identifier",
               "package_identifier"}


def _walk(node):
    st = [node]
    while st:
        n = st.pop()
        yield n
        st.extend(n.children)


class GenericDetector:
    def __init__(self, lang: str, kb: KnowledgeBase):
        self.lang = lang
        self.kb = kb
        mod, self.string_types = GRAMMARS[lang]
        self._parser = Parser(Language(importlib.import_module(mod).language()))

    def scan(self, path: str, source: str) -> list[Finding]:
        try:
            tree = params.parse(self._parser, source)
        except (ValueError, RuntimeError):
            return []
        lines = source.splitlines()
        findings: list[Finding] = []
        seen: set = set()

        def snip(line):
            return lines[line - 1].strip() if 0 < line <= len(lines) else ""

        owner = LibraryOwner()

        def add(algo, line, kind, evidence, raw, sink=False, library=None):
            key = (raw, line, algo.canonical if algo else None, kind, sink)
            if key in seen:
                return
            seen.add(key)
            if library is None and algo is not None:
                library = owner.sole               # the module that provides this algorithm
            asset = (AssetType.PROTOCOL if (algo and algo.family == "protocol")
                     else AssetType.LIBRARY if kind == "library"
                     else AssetType.RELATED_MATERIAL if (sink and not algo)
                     else AssetType.ALGORITHM)
            findings.append(Finding(
                raw=raw, asset_type=asset, algorithm=algo, library=library,
                location=Location(file=path, line=line, snippet=snip(line)),
                evidence=evidence, is_sink=sink,
                detector=f"{self.lang}-treesitter", confidence=0.75,
                confidence_level="name-only"))

        # ---- pass 1: imports -> relevance + libraries + sinks + path algorithms
        relevant = False
        for n in _walk(tree.root_node):
            if n.type not in _IMPORT_TYPES:
                continue
            mod = self._import_module(n)
            if not mod:
                continue
            line = n.start_point[0] + 1
            lib = self.kb.crypto_module_for(self.lang, mod)
            if lib:
                relevant = True
                owner.add(lib)
                add(None, line, "library", f"imports crypto module '{mod}'", mod, library=lib)
                for algo in self.kb.matches_in_name(mod):     # e.g. crypto/sha256 -> SHA-256
                    add(algo, line, "algo", f"{algo.canonical} via import {mod}", mod, library=lib)
            if self.kb.is_sink_module(self.lang, mod):
                add(None, line, "sink", f"network module '{mod}'", mod, sink=True,
                    library=lib or re.split(r"[./:]", mod)[0])
        if not relevant:
            return findings   # gate: skip files that don't import any crypto module

        # ---- pass 2: strings + identifiers in a crypto-relevant file
        init_sizes: list[tuple[int, int]] = []      # (bits, line) from initialize(N)-style calls
        for n in _walk(tree.root_node):
            t = n.type
            if t in self.string_types:
                val = n.text.decode("utf-8", "replace").strip(" \t\r\n\"'`<>")
                if not params.is_spec(val) or params.is_compared(n):
                    continue
                for algo in self.kb.matches_in_name(val):
                    add(algo, n.start_point[0] + 1, "algo",
                        f"algorithm string '{val[:40]}'", val[:64])
            elif t in _NAME_TYPES:
                txt = n.text.decode("utf-8", "replace")
                for algo in self.kb.matches_in_name(txt):
                    add(algo, n.start_point[0] + 1, "algo", f"use of {txt[:40]}", txt[:64])
            elif t in _CALL_TYPES:
                self._handle_call_size(n, add, init_sizes)

        self._refine_rsa_size(findings, init_sizes, add)
        # if a sized RSA was found, drop the generic "RSA" placeholder
        if any(f.algorithm and f.algorithm.name == "RSA" and f.algorithm.parameter_set
               for f in findings):
            findings = [f for f in findings
                        if not (f.algorithm and f.algorithm.canonical == "RSA")]
        return findings

    # ------------------------------------------------------------------ #
    # numeric key-size extraction (RSA)
    # ------------------------------------------------------------------ #
    @staticmethod
    def _int_args(node) -> list[int]:
        out = []
        for d in _walk(node):
            if "integer" in d.type or d.type in ("number_literal", "int_literal"):
                txt = re.sub(r"[uUlL_]+$", "", d.text.decode("utf-8", "replace"))
                try:
                    out.append(int(txt, 0))
                except ValueError:
                    pass
        return out

    def _handle_call_size(self, node, add, init_sizes):
        callee = node.text.decode("utf-8", "replace").split("(", 1)[0]
        ints = [i for i in self._int_args(node) if i in params.RSA_SIZES]
        if not ints:
            return
        line = node.start_point[0] + 1
        algos = self.kb.matches_in_name(callee)
        if any(a.name == "RSA" for a in algos):           # RSA construction with explicit size
            for bits in ints:
                rsa = self.kb.by_canonical(f"RSA-{bits}") or params.build_rsa(bits)
                add(rsa, line, "algo", f"RSA-{bits} via {callee.strip()[:40]}(…)", f"RSA-{bits}")
        elif any(tok in callee.lower() for tok in _INIT_NAMES):
            for bits in ints:                              # e.g. JCA kpg.initialize(2048)
                init_sizes.append((bits, line))

    def _refine_rsa_size(self, findings, init_sizes, add):
        """Apply initialize(N)-style sizes to a generic RSA, when RSA is the only
        asymmetric key type seen (otherwise the size is ambiguous)."""
        has_generic_rsa = any(f.algorithm and f.algorithm.canonical == "RSA" for f in findings)
        has_sized_rsa = any(f.algorithm and f.algorithm.name == "RSA" and f.algorithm.parameter_set
                            for f in findings)
        other_asym = any(f.algorithm and f.algorithm.family == "asymmetric"
                         and f.algorithm.name != "RSA" for f in findings)
        if has_generic_rsa and not has_sized_rsa and not other_asym:
            for bits, line in init_sizes:
                rsa = self.kb.by_canonical(f"RSA-{bits}") or params.build_rsa(bits)
                add(rsa, line, "algo", f"RSA-{bits} (key size from initialize({bits}))", f"RSA-{bits}")

    def _import_module(self, node):
        txt = node.text.decode("utf-8", "replace").strip()
        t = node.type
        if t == "preproc_include":                       # C/C++: #include <openssl/sha.h>
            m = re.search(r'[<"]([^>"]+)[>"]', txt)
            return m.group(1) if m else None
        if t in ("import_spec", "import_declaration"):    # Go quoted path / Java dotted
            q = re.search(r'"([^"]+)"', txt)
            if q:
                return q.group(1)
            m = re.sub(r"^import\s+(static\s+)?", "", txt).rstrip(";").strip()
            return m or None
        if t == "using_directive":                        # C#: using System.Security.Cryptography;
            m = re.sub(r"^using\s+(static\s+)?", "", txt).rstrip(";").strip()
            return re.sub(r"^[A-Za-z_]\w*\s*=\s*", "", m) or None
        if t == "use_declaration":                        # Rust: use sha2::Sha256;
            m = re.sub(r"^use\s+", "", txt).rstrip(";").strip()
            return m.split(" as ")[0].strip() or None
        return None
