"""AST-based cryptography detector for Python source.

Detection works in two passes over the standard-library `ast`:

  Pass A — build an *import table* mapping each local binding to the fully
           qualified module/symbol it refers to (handles ``as`` aliases and
           ``from x import y``).
  Pass B — walk the tree and, using the import table, resolve attribute/name
           chains to their fully qualified dotted path, then match against the
           knowledge base:
             * resolved symbol is a known crypto API   -> algorithm finding
             * string literal argument normalizes to an algorithm -> finding
             * resolved symbol/module is a known sink   -> sink finding

This is the "AST + signature DB" hybrid: structure comes from the AST, meaning
comes from the knowledge base. It is intentionally conservative (exact symbol
matches) to keep false positives low; precision/recall trade-offs are a natural
evaluation axis for the thesis.
"""
from __future__ import annotations

import ast
import re
import warnings

from ..knowledge.base import KnowledgeBase
from ..model import AssetType, Finding, Location
from . import params
from .text import TextDetector

LANG = "python"

# SSH key-exchange identifiers (RFC 4253/4419/5656/8268/8731 + OpenSSH), each
# decomposed into the primitives it entails. These standardized names are the
# only static signal for protocols implemented as raw modular arithmetic — e.g.
# paramiko does `diffie-hellman-group14-sha256` as `pow(g, x, p)` with no library
# symbol to resolve. Transcribed from the registries; matched as exact strings and
# density-guarded (>= 2 distinct), so an incidental string can't trigger them.
SSH_KEX = {
    "diffie-hellman-group1-sha1": ["DH", "SHA-1"],
    "diffie-hellman-group14-sha1": ["DH", "SHA-1"],
    "diffie-hellman-group14-sha256": ["DH", "SHA-256"],
    "diffie-hellman-group15-sha512": ["DH", "SHA-512"],
    "diffie-hellman-group16-sha512": ["DH", "SHA-512"],
    "diffie-hellman-group17-sha512": ["DH", "SHA-512"],
    "diffie-hellman-group18-sha512": ["DH", "SHA-512"],
    "diffie-hellman-group-exchange-sha1": ["DH", "SHA-1"],
    "diffie-hellman-group-exchange-sha256": ["DH", "SHA-256"],
    "ecdh-sha2-nistp256": ["ECDH", "EC-P256", "SHA-256"],
    "ecdh-sha2-nistp384": ["ECDH", "EC-P384", "SHA-384"],
    "ecdh-sha2-nistp521": ["ECDH", "EC-P521", "SHA-512"],
    "curve25519-sha256": ["X25519", "SHA-256"],
    "curve25519-sha256@libssh.org": ["X25519", "SHA-256"],
    "curve448-sha512": ["X448", "SHA-512"],
    # PQ/T hybrids — one asset each, rated quantum-safe (not decomposed into X25519 + KEM)
    "mlkem768x25519-sha256": ["X25519MLKEM768", "SHA-256"],
    "mlkem768nistp256-sha256": ["SecP256r1MLKEM768", "SHA-256"],
    "mlkem1024nistp384-sha384": ["SecP384r1MLKEM1024", "SHA-384"],
    "sntrup761x25519-sha512": ["sntrup761x25519-sha512"],
    "sntrup761x25519-sha512@openssh.com": ["sntrup761x25519-sha512"],
}


_PYCA = r"cryptography\.hazmat\.primitives\.ciphers(?:\.\w+)*?\."
_PYCA_ECB = re.compile(_PYCA + r"ECB")
_PYCA_CIPHER = re.compile(_PYCA + r"algorithms\.(\w+)")
_PYCRYPTODOME_ECB = re.compile(r"Crypto(?:dome)?\.Cipher\.(\w+)\.MODE_ECB")
_PYCRYPTODOME_NEW = re.compile(r"Crypto(?:dome)?\.Cipher\.(\w+)\.new")


class PythonDetector:
    def __init__(self, kb: KnowledgeBase):
        self.kb = kb

    def scan(self, path: str, source: str) -> list[Finding]:
        try:
            # third-party code (a container image's site-packages, vendored sources) happily
            # contains invalid escape sequences; compiling it must not print warnings over
            # the scan output. Only the AST is of interest here.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                warnings.simplefilter("ignore", DeprecationWarning)
                tree = ast.parse(source)
        except (SyntaxError, ValueError):       # e.g. Python 2: read it as plain text instead
            return TextDetector(LANG, self.kb).scan(path, source)

        tree = params.inline_names(tree)
        # hashlib.md5(…, usedforsecurity=False): the code states that nothing depends on it
        harmless = {id(part) for call in ast.walk(tree) if isinstance(call, ast.Call)
                    and any(kw.arg == "usedforsecurity" and isinstance(kw.value, ast.Constant)
                            and kw.value.value is False for kw in call.keywords)
                    for part in (call, call.func)}
        lines = source.splitlines()
        imports = self._build_import_table(tree)
        import_targets = set(imports.values())
        findings: list[Finding] = []
        seen: set[tuple] = set()

        def file_imports(module: str) -> bool:
            """True if the file imports `module` (exact or as a dotted prefix)."""
            return any(t == module or t.startswith(module + ".") for t in import_targets)

        def add(f: Finding) -> None:
            canonical = f.algorithm.canonical if f.algorithm else None
            key = (f.raw, f.location.line, f.location.symbol,
                   f.asset_type, f.is_sink, canonical)
            if key not in seen:
                seen.add(key)
                findings.append(f)

        def snippet(lineno: int) -> str:
            return lines[lineno - 1].strip() if 0 < lineno <= len(lines) else ""

        # Library + sink presence from imports themselves
        findings.extend(self._import_findings(imports, path, snippet))

        for node in ast.walk(tree):
            # symbol-based algorithm detection (attributes and bare names)
            if isinstance(node, (ast.Attribute, ast.Name)):
                dotted = self._dotted(node)
                if not dotted:
                    continue
                resolved = self._resolve(dotted, imports)
                canonical = self.kb.symbol_algorithm(LANG, resolved)
                if canonical:
                    algo = self.kb.by_canonical(canonical)
                    add(Finding(
                        raw=resolved,
                        asset_type=(AssetType.PROTOCOL if algo and algo.family == "protocol"
                                    else AssetType.ALGORITHM),
                        algorithm=algo,
                        library=self.kb.library_for_symbol(LANG, resolved),
                        location=Location(file=path, line=node.lineno,
                                          symbol=resolved, snippet=snippet(node.lineno)),
                        evidence=f"use of {resolved}",
                        metadata={"nonSecurity": True} if id(node) in harmless else {},
                        is_sink=self.kb.is_sink_symbol(LANG, resolved),
                        detector="python-ast",
                        confidence=0.95,
                    ))

            # call-based: sinks + string-argument normalization
            if isinstance(node, ast.Call):
                func_dotted = self._dotted(node.func)
                if not func_dotted:
                    continue
                resolved = self._resolve(func_dotted, imports)

                # distinctive method names that imply an algorithm regardless of the
                # receiver (e.g. pyOpenSSL `context.set_tmp_ecdh` -> ECDH), gated on the
                # owning module being imported (keeps FPs near zero for instance-method
                # calls that the import table cannot resolve).
                method = func_dotted.rsplit(".", 1)[-1]
                ma = self.kb.method_algorithms(LANG).get(method)
                if ma and file_imports(ma["module"]):
                    m_algo = self.kb.by_canonical(ma["algo"])
                    if m_algo:
                        add(Finding(
                            raw=method,
                            asset_type=(AssetType.PROTOCOL if m_algo.family == "protocol"
                                        else AssetType.ALGORITHM),
                            algorithm=m_algo,
                            library=self.kb.is_crypto_module(LANG, ma["module"]) or ma["module"],
                            location=Location(file=path, line=node.lineno,
                                              symbol=method, snippet=snippet(node.lineno)),
                            evidence=f"{method}(...) — {ma['module']} method implies {m_algo.canonical}",
                            detector="python-ast",
                            confidence=0.9,
                        ))

                # parametric symbols: read the real key size / curve from args
                entry = self.kb.symbol_value(LANG, resolved)
                if isinstance(entry, dict):
                    algo = self._parametric(entry, node)
                    if algo:
                        algo = self.kb.by_canonical(algo.canonical) or algo
                        add(Finding(
                            raw=resolved,
                            asset_type=AssetType.ALGORITHM,
                            algorithm=algo,
                            library=self.kb.library_for_symbol(LANG, resolved),
                            location=Location(file=path, line=node.lineno,
                                              symbol=resolved, snippet=snippet(node.lineno)),
                            evidence=f"{resolved}(...) -> {algo.canonical}",
                            detector="python-ast",
                            confidence=0.95,
                            # size/curve came from a real call-argument literal
                            confidence_level=("literal" if (algo.parameter_set or algo.mode)
                                              else "resolved"),
                        ))

                if self.kb.is_sink_symbol(LANG, resolved):
                    add(Finding(
                        raw=resolved,
                        asset_type=AssetType.RELATED_MATERIAL,
                        algorithm=None,
                        library=self.kb.library_for_symbol(LANG, resolved)
                                 or resolved.split(".", 1)[0],
                        location=Location(file=path, line=node.lineno,
                                          symbol=resolved, snippet=snippet(node.lineno)),
                        evidence=f"network/external sink: {resolved}(...)",
                        is_sink=True,
                        detector="python-ast",
                        confidence=0.9,
                        notes="Outbound/external I/O — relevant for transport crypto.",
                    ))

                # only mine string args of calls inside a known crypto module
                top = resolved.split(".", 1)[0]
                if self.kb.is_crypto_module(LANG, top):
                    for s in self._string_args(node):
                        algo = self.kb.normalize(s)
                        if algo:
                            add(Finding(
                                raw=s,
                                asset_type=AssetType.ALGORITHM,
                                algorithm=algo,
                                library=self.kb.is_crypto_module(LANG, top),
                                location=Location(file=path, line=node.lineno,
                                                  symbol=resolved, snippet=snippet(node.lineno)),
                                evidence=f"algorithm string '{s}' in {resolved}(...)",
                                metadata={"nonSecurity": True} if id(node) in harmless else {},
                                detector="python-ast",
                                confidence=0.85,
                                # algorithm pinned by a source string literal
                                confidence_level="literal",
                            ))

                # PQC libs encode the algorithm in the module path (pqcrypto.kem.kyber768)
                if self.kb.is_algo_in_path(LANG, top):
                    for seg in resolved.split("."):
                        algo = self.kb.normalize(seg)
                        if algo:
                            add(Finding(
                                raw=seg,
                                asset_type=AssetType.ALGORITHM,
                                algorithm=algo,
                                library=self.kb.is_crypto_module(LANG, top) or top,
                                location=Location(file=path, line=node.lineno,
                                                  symbol=resolved, snippet=snippet(node.lineno)),
                                evidence=f"PQC algorithm '{seg}' in module path {resolved}",
                                detector="python-ast",
                                confidence=0.8,
                            ))
                            break

        self._ecb_findings(tree, imports, path, snippet, add)
        findings.extend(self._protocol_findings(tree, path, snippet))
        return findings

    def _ecb_findings(self, tree, imports, path, snippet, add) -> None:
        """AES in ECB mode, which the cipher class alone does not show:
        ``Cipher(algorithms.AES(k), modes.ECB())`` and ``AES.new(k, AES.MODE_ECB)``."""
        ciphers: dict[int, str] = {}            # id(mode reference) -> cipher it is used with
        in_file: set[str] = set()               # pyca ciphers the file uses at all
        modes: list[tuple[ast.AST, str]] = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.Attribute, ast.Name)):
                resolved = self._resolve(self._dotted(node) or "", imports)
                if _PYCA_ECB.fullmatch(resolved):
                    modes.append((node, resolved))
                elif m := _PYCA_CIPHER.fullmatch(resolved):
                    in_file.add(m.group(1))
                elif m := _PYCRYPTODOME_ECB.fullmatch(resolved):
                    modes.append((node, resolved))
                    ciphers[id(node)] = m.group(1)
            elif isinstance(node, ast.Call):
                parts = [*node.args, *(kw.value for kw in node.keywords)]
                resolved = self._resolve(self._dotted(node.func) or "", imports)
                if (m := _PYCRYPTODOME_NEW.fullmatch(resolved)) and any(
                        isinstance(mode, ast.Constant) and mode.value == 1 for mode in
                        [*node.args[1:2], *(k.value for k in node.keywords if k.arg == "mode")]):
                    modes.append((node, resolved))          # MODE_ECB is the number 1
                    ciphers[id(node)] = m.group(1)
                names = [(p, self._resolve(self._dotted(p) or "", imports)) for p in
                         (p.func if isinstance(p, ast.Call) else p for p in parts)]
                cipher = next((m.group(1) for _, r in names
                               if (m := _PYCA_CIPHER.fullmatch(r))), None)
                if cipher:
                    ciphers.update((id(p), cipher) for p, r in names if _PYCA_ECB.fullmatch(r))
        for node, resolved in modes:
            # a mode built on a line of its own: every AES class the file uses may run in it
            used = [ciphers[id(node)]] if id(node) in ciphers else sorted(in_file)
            for canonical in dict.fromkeys(filter(None, map(params.aes_ecb, used))):
                add(Finding(
                    raw=resolved, asset_type=AssetType.ALGORITHM,
                    algorithm=self.kb.by_canonical(canonical),
                    library=self.kb.library_for_symbol(LANG, resolved)
                             or self.kb.is_crypto_module(LANG, resolved.split(".", 1)[0]),
                    location=Location(file=path, line=node.lineno, symbol=resolved,
                                      snippet=snippet(node.lineno)),
                    evidence=f"{canonical} via {resolved}", detector="python-ast",
                    confidence=0.95 if id(node) in ciphers else 0.8,
                    confidence_level="literal" if id(node) in ciphers else "resolved"))

    def _protocol_findings(self, tree: ast.AST, path: str, snippet) -> list[Finding]:
        """Recognize standardized SSH key-exchange identifier strings.

        Closes the gap where a protocol is implemented as raw arithmetic with no
        resolvable library symbol (paramiko's DH groups), by reading the IANA/
        OpenSSH algorithm name instead. Density-guarded (>= 2 distinct identifiers
        in the file) to keep precision high."""
        present: dict[str, int] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) \
                    and node.value in SSH_KEX:
                present.setdefault(node.value, node.lineno)
        if len(present) < 2:
            return []
        out: list[Finding] = []
        for ident, lineno in present.items():
            for canon in SSH_KEX[ident]:
                algo = self.kb.by_canonical(canon)
                if algo is None:
                    continue
                out.append(Finding(
                    raw=ident, asset_type=AssetType.ALGORITHM, algorithm=algo,
                    library=None,
                    location=Location(file=path, line=lineno,
                                      symbol=f"SSH-KEX:{ident}", snippet=snippet(lineno)),
                    evidence=f"SSH key-exchange identifier '{ident}' entails {algo.canonical}",
                    detector="python-ast", confidence=0.7, confidence_level="resolved"))
        return out

    # ------------------------------------------------------------------ #
    # import table
    # ------------------------------------------------------------------ #
    def _build_import_table(self, tree: ast.AST) -> dict[str, str]:
        """Local binding -> fully qualified module/symbol path."""
        table: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        table[alias.asname] = alias.name
                    else:
                        # `import a.b.c` binds the top package `a`
                        top = alias.name.split(".")[0]
                        table[top] = top
            elif isinstance(node, ast.ImportFrom):
                if node.level and not node.module:
                    continue  # relative `from . import x` — best-effort skip
                module = node.module or ""
                for alias in node.names:
                    local = alias.asname or alias.name
                    table[local] = f"{module}.{alias.name}" if module else alias.name
        return table

    # ------------------------------------------------------------------ #
    # resolution helpers
    # ------------------------------------------------------------------ #
    @staticmethod
    def _dotted(node: ast.AST) -> str | None:
        """Flatten an attribute/name chain into a dotted string, else None."""
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(node.id)
            parts.reverse()
            return ".".join(parts)
        return None

    @staticmethod
    def _resolve(dotted: str, imports: dict[str, str]) -> str:
        """Rewrite the first segment through the import table."""
        parts = dotted.split(".")
        if parts[0] in imports:
            return ".".join([imports[parts[0]], *parts[1:]])
        return dotted

    @staticmethod
    def _parametric(entry: dict, call: ast.Call):
        """Compose a sized algorithm from a parametric symbol's call arguments."""
        kind = entry.get("param")
        if kind == "rsa_keysize_kw":
            return params.build_rsa(params.int_kwarg(call, "key_size"))
        if kind == "rsa_keysize_pos":
            return params.build_rsa(params.first_positional_int(call))
        if kind == "ec_curve":
            return params.build_ec(params.find_curve(call),
                                   primitive=entry.get("primitive", "key-agree"),
                                   name=entry.get("name", "EC"))
        return None

    @staticmethod
    def _string_args(call: ast.Call) -> list[str]:
        out: list[str] = []
        for arg in list(call.args) + [kw.value for kw in call.keywords]:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                out.append(arg.value)
        return out

    def _import_findings(self, imports: dict[str, str], path: str, snippet) -> list[Finding]:
        out: list[Finding] = []
        seen_libs: set[str] = set()
        for full in imports.values():
            top = full.split(".")[0]
            lib = self.kb.is_crypto_module(LANG, top)
            if lib and lib not in seen_libs:
                seen_libs.add(lib)
                out.append(Finding(
                    raw=full,
                    asset_type=AssetType.LIBRARY,
                    algorithm=None,
                    library=lib,
                    location=Location(file=path, line=1, symbol=full),
                    evidence=f"imports crypto library '{lib}' ({full})",
                    detector="python-ast",
                    confidence=0.7,
                    notes="Library presence; not necessarily an active algorithm use.",
                ))
        return out
