"""tree-sitter based cryptography detector for JavaScript.

Mirrors the Python detector's hybrid approach (structure from the AST, meaning
from the knowledge base) but for JS, where algorithms are overwhelmingly passed
as *strings*: ``crypto.createHash('sha256')``,
``crypto.createCipheriv('aes-256-gcm', …)``, ``subtle.digest('SHA-256', …)``,
``jwt.sign(p, k, { algorithm: 'RS256' })``. So the dominant mechanism is mining
string literals out of calls into a known crypto module and normalizing them.

Resolution handles both ``require()`` and ESM ``import`` bindings (incl.
destructuring and aliases), so ``crypto.subtle.digest`` resolves correctly
regardless of how ``crypto`` was imported.
"""
from __future__ import annotations

import os
import re

import tree_sitter_javascript as tsjs
from tree_sitter import Language, Parser

try:
    import tree_sitter_typescript as tsts  # optional: TypeScript / TSX grammars
except ImportError:
    tsts = None

from ..knowledge.base import KnowledgeBase
from ..model import AssetType, Finding, Location
from . import params

LANG = "javascript"
_QUOTES = "'\"`"
# leading global objects that front-end code prefixes onto the crypto API
_GLOBALS = {"window", "globalThis", "self", "global"}
# crypto libraries commonly loaded globally via <script src> (no import binding)
_GLOBAL_LIBS = {"CryptoJS": "crypto-js"}
# file extension -> tree-sitter grammar (default: plain JavaScript, which also parses JSX)
_EXT_GRAMMAR = {".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx"}
# extensions whose crypto lives inside <script>…</script> blocks
_EXTRACT_EXT = {".vue", ".svelte", ".html", ".htm"}
# tokenize an identifier (snake/kebab/camelCase + digits): createFrodoKEM1344AES -> Frodo, KEM, …
_TOKENS = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
_SCRIPT_BLOCK = re.compile(r"(<script\b[^>]*>)(.*?)(</script\s*>)", re.DOTALL | re.IGNORECASE)
_LANG_TS = re.compile(r"""lang\s*=\s*["'](ts|typescript)["']""", re.IGNORECASE)
_TYPE_ATTR = re.compile(r"""type\s*=\s*["']([^"']*)["']""", re.IGNORECASE)
# script `type` values that actually contain JavaScript/TypeScript
_JS_TYPES = {"", "module", "text/javascript", "application/javascript",
             "text/babel", "text/jsx", "text/typescript", "application/typescript"}
# keys that mark an object literal as a WebCrypto "AlgorithmIdentifier" dictionary
# (https://w3c.github.io/webcrypto/) — their presence next to a `name` is a strong,
# precise signal that `{ name: 'ECDSA', namedCurve: 'P-384', … }` is a crypto algo.
_WEBCRYPTO_KEYS = {"namedCurve", "hash", "modulusLength", "publicExponent",
                   "saltLength", "length", "tagLength", "iv", "counter", "salt",
                   "iterations", "additionalData"}

# Node.js `crypto` algorithm sinks: the FUNCTION itself fixes a primitive (a
# createHmac() is HMAC, pbkdf2() is PBKDF2, …) and its algorithm argument names a
# cipher or hash. `inherent` is emitted unconditionally (the call *is* that
# algorithm); `arg_class` says what kind of algorithm the argument selects, used
# to recover it from in-file configuration when it is a variable, not a literal.
NODE_CRYPTO_SINKS = {
    "createHmac": ("HMAC", "hash"),
    "createHash": (None, "hash"),
    "createCipheriv": (None, "cipher"),
    "createDecipheriv": (None, "cipher"),
    "createCipher": (None, "cipher"),
    "createDecipher": (None, "cipher"),
    "createSign": (None, "hash"),
    "createVerify": (None, "hash"),
    "pbkdf2": ("PBKDF2", "hash"),
    "pbkdf2Sync": ("PBKDF2", "hash"),
    "scrypt": ("scrypt", None),
    "scryptSync": ("scrypt", None),
    "hkdf": ("HKDF", None),
    "hkdfSync": ("HKDF", None),
    "createDiffieHellman": ("DH", None),
    "createDiffieHellmanGroup": ("DH", None),
    "createECDH": ("ECDH", None),     # curves are recovered by `_curve_findings` below
}

# Node `KeyObject.asymmetricKeyType` values -> the algorithm they denote. Code that
# uses the one-shot KeyObject API (createPrivateKey(pem) + sign(alg, m, {key})) never
# names the asymmetric algorithm in a call, but it almost always *branches* on the key
# type (`key.asymmetricKeyType !== 'ed25519'`); that comparison string reveals it.
KEY_TYPE_ALG = {
    "rsa": "RSA", "rsa-pss": "RSA", "ec": "ECDSA", "dsa": "DSA",
    "ed25519": "Ed25519", "ed448": "Ed448", "x25519": "X25519", "x448": "X448",
}

# Node's crypto module under its import names, and the KeyObject operations that put a
# key to use (gate for the asymmetricKeyType heuristic below)
_NODE_CRYPTO_MODULES = {"crypto", "node:crypto"}
# modules whose option objects configure TLS (tls.connect/createServer/createSecureContext,
# https.Agent/createServer, http2.createSecureServer)
_NODE_TLS_MODULES = {"tls", "node:tls", "https", "node:https", "http2", "node:http2"}
# Node's TLS option values -> protocol version (minVersion/maxVersion use the `TLSv1.x`
# spelling, the legacy secureProtocol the OpenSSL method name)
_TLS_OPTION_VERSIONS = {
    "tlsv1": "TLS1.0", "tlsv1.1": "TLS1.1", "tlsv1.2": "TLS1.2", "tlsv1.3": "TLS1.3",
    "sslv3_method": "SSL3.0", "sslv3_client_method": "SSL3.0", "sslv3_server_method": "SSL3.0",
    "sslv2_method": "SSL2.0",
    "tlsv1_method": "TLS1.0", "tlsv1_client_method": "TLS1.0", "tlsv1_server_method": "TLS1.0",
    "tlsv1_1_method": "TLS1.1", "tlsv1_1_client_method": "TLS1.1",
    "tlsv1_1_server_method": "TLS1.1",
    "tlsv1_2_method": "TLS1.2", "tlsv1_2_client_method": "TLS1.2",
    "tlsv1_2_server_method": "TLS1.2",
}
_KEYOBJECT_OPS = re.compile(
    r"\b(?:createSign|createVerify|publicEncrypt|privateDecrypt|privateEncrypt|"
    r"publicDecrypt|diffieHellman)\s*\(|\bcrypto\.(?:sign|verify)\s*\(")

# JOSE/JWT libraries: importing one is strong context that even a *single* JWA token
# in the file (e.g. a VAPID signer using only 'ES256') really denotes that algorithm.
JOSE_LIBS = {"jws", "jwa", "jose", "jsonwebtoken", "jwt", "jose-jwe", "node-jose"}
# Node-crypto sinks whose function name is distinctive enough to recognize even
# when the crypto module is reached indirectly (e.g. a wrapper re-exports it as
# `helpers.nodeCrypto.createECDH`), where the usual `is_crypto_module` gate fails.
_DISTINCTIVE_SINKS = {"createECDH", "hkdf", "hkdfSync"}
# which CryptoAlgorithm primitives satisfy a sink's `arg_class`
_SINK_CLASS_PRIMITIVES = {
    "cipher": {"block-cipher", "stream-cipher", "ae"},
    "hash": {"hash"},
}

# JWA (RFC 7518 / RFC 8037, + the JOSE ML-DSA draft) algorithm identifiers, each
# decomposed into the cryptographic primitives it entails. These are *standard
# facts*, transcribed from the registries — not heuristics: e.g. "RS384" IS
# RSASSA-PKCS1-v1_5 with SHA-384. Used to recover algorithm intent from libraries
# that only carry the JWA token and delegate the actual crypto (jws/jwa, etc.).
# Ambiguous tokens ("none", "dir") are deliberately excluded.
JWA_ALG = {
    "HS256": ["HMAC", "SHA-256"], "HS384": ["HMAC", "SHA-384"], "HS512": ["HMAC", "SHA-512"],
    "RS256": ["RSA", "SHA-256"], "RS384": ["RSA", "SHA-384"], "RS512": ["RSA", "SHA-512"],
    "PS256": ["RSA", "SHA-256"], "PS384": ["RSA", "SHA-384"], "PS512": ["RSA", "SHA-512"],
    "ES256": ["ECDSA", "SHA-256"], "ES384": ["ECDSA", "SHA-384"], "ES512": ["ECDSA", "SHA-512"],
    "ES256K": ["ECDSA", "SHA-256"],
    "EdDSA": ["Ed25519"], "Ed25519": ["Ed25519"], "Ed448": ["Ed448"],
    "ML-DSA-44": ["ML-DSA-44"], "ML-DSA-65": ["ML-DSA-65"], "ML-DSA-87": ["ML-DSA-87"],
    "RSA1_5": ["RSA"], "RSA-OAEP": ["RSA", "SHA-1"], "RSA-OAEP-256": ["RSA", "SHA-256"],
    "RSA-OAEP-384": ["RSA", "SHA-384"], "RSA-OAEP-512": ["RSA", "SHA-512"],
    "ECDH-ES": ["ECDH"], "ECDH-ES+A128KW": ["ECDH", "AES"],
    "ECDH-ES+A192KW": ["ECDH", "AES"], "ECDH-ES+A256KW": ["ECDH", "AES"],
    "A128KW": ["AES"], "A192KW": ["AES"], "A256KW": ["AES"],
    "A128GCMKW": ["AES-GCM"], "A192GCMKW": ["AES-GCM"], "A256GCMKW": ["AES-GCM"],
    "PBES2-HS256+A128KW": ["PBKDF2", "HMAC", "SHA-256", "AES"],
    "PBES2-HS384+A192KW": ["PBKDF2", "HMAC", "SHA-384", "AES"],
    "PBES2-HS512+A256KW": ["PBKDF2", "HMAC", "SHA-512", "AES"],
    "A128CBC-HS256": ["AES", "HMAC", "SHA-256"], "A192CBC-HS384": ["AES", "HMAC", "SHA-384"],
    "A256CBC-HS512": ["AES", "HMAC", "SHA-512"],
    "A128GCM": ["AES-GCM"], "A192GCM": ["AES-GCM"], "A256GCM": ["AES-GCM"],
    "HKDF-SHA-1": ["HKDF", "SHA-1"], "HKDF-SHA-256": ["HKDF", "SHA-256"],
    "HKDF-SHA-384": ["HKDF", "SHA-384"], "HKDF-SHA-512": ["HKDF", "SHA-512"],
}


def extract_sfc_script(source: str):
    """Blank everything outside <script> blocks (.vue/.svelte/.html).

    Non-script characters become spaces (newlines kept), so byte offsets and
    line numbers stay identical to the original file — occurrence locations
    therefore point at the real line. Script blocks whose `type` is non-JS
    (JSON, importmap, templates) are skipped. Returns (blanked_source, grammar)
    or (None, _) when there is no scannable script block.
    """
    spans, grammar = [], "javascript"
    for m in _SCRIPT_BLOCK.finditer(source):
        attrs = m.group(1)
        tm = _TYPE_ATTR.search(attrs)
        if tm and tm.group(1).strip().lower() not in _JS_TYPES:
            continue                                  # skip JSON/importmap/template scripts
        if _LANG_TS.search(attrs) or (tm and "typescript" in tm.group(1).lower()):
            grammar = "typescript"
        spans.append((m.start(2), m.end(2)))
    if not spans:
        return None, grammar
    keep = bytearray(len(source))
    for s, e in spans:
        for i in range(s, e):
            keep[i] = 1
    blanked = "".join(c if (keep[i] or c == "\n") else " " for i, c in enumerate(source))
    return blanked, grammar


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(n.children)


def _str_value(node) -> str:
    t = node.text.decode("utf-8", "replace")
    return t[1:-1] if len(t) >= 2 and t[0] in _QUOTES else t


class JavaScriptDetector:
    def __init__(self, kb: KnowledgeBase):
        self.kb = kb
        self._parsers: dict[str, Parser] = {}

    def _parser(self, grammar: str) -> Parser:
        if grammar != "javascript" and tsts is None:
            grammar = "javascript"               # best-effort fallback if TS grammar absent
        if grammar not in self._parsers:
            if grammar == "typescript":
                lang = Language(tsts.language_typescript())
            elif grammar == "tsx":
                lang = Language(tsts.language_tsx())
            else:
                lang = Language(tsjs.language())
            self._parsers[grammar] = Parser(lang)
        return self._parsers[grammar]

    def scan(self, path: str, source: str) -> list[Finding]:
        ext = os.path.splitext(path)[1].lower()
        if ext in _EXTRACT_EXT:                  # .vue/.svelte/.html: scan only <script> blocks
            source, grammar = extract_sfc_script(source)
            if source is None:
                return []
        else:
            grammar = _EXT_GRAMMAR.get(ext, "javascript")
        try:
            tree = params.parse(self._parser(grammar), source)
        except (ValueError, RuntimeError):
            return []

        lines = source.splitlines()
        imports = self._build_import_table(tree)
        findings: list[Finding] = []
        seen: set[tuple] = set()

        def add(f: Finding) -> None:
            canonical = f.algorithm.canonical if f.algorithm else None
            key = (f.raw, f.location.line, f.location.symbol, f.asset_type,
                   f.is_sink, canonical)
            if key not in seen:
                seen.add(key)
                findings.append(f)

        def snippet(line: int) -> str:
            return lines[line - 1].strip() if 0 < line <= len(lines) else ""

        findings.extend(self._import_findings(imports, path))

        # WebCrypto AlgorithmIdentifier object literals (`{ name: 'ECDSA', … }`).
        # These are frequently *returned by a helper* and passed to crypto.subtle
        # by reference, so the algorithm name never appears as a direct call
        # argument — the string-arg miner below misses them. Recognizing the
        # object shape recovers them. Gated on the file actually using WebCrypto
        # to keep precision high (a bare `{ name: 'AES' }` config is not crypto).
        uses_webcrypto = ".subtle" in source or "crypto.subtle" in source
        for f in self._webcrypto_object_findings(tree, path, snippet, uses_webcrypto):
            add(f)
        for f in self._namespace_algo_findings(tree, path, snippet, imports):
            add(f)

        need_dataflow: dict[str, int] = {}   # arg_class -> line of a sink that needs it
        for node in _walk(tree.root_node):
            if node.type != "call_expression":
                continue
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            dotted = self._flatten(fn) if fn else None
            if not dotted:
                continue
            resolved = self._resolve(dotted, imports)
            line = node.start_point[0] + 1

            # fixed symbol -> algorithm (match the longest known prefix, e.g.
            # crypto-js.TripleDES.encrypt -> crypto-js.TripleDES)
            sym, canonical = self._match_symbol(resolved)
            if canonical:
                algo = self.kb.by_canonical(canonical)
                add(Finding(raw=sym, asset_type=AssetType.ALGORITHM, algorithm=algo,
                            library=self.kb.library_for_symbol(LANG, sym),
                            location=Location(file=path, line=line, symbol=sym,
                                              snippet=snippet(line)),
                            evidence=f"use of {sym}", detector="js-treesitter",
                            confidence=0.9))

            # sink
            if self._is_sink(dotted, resolved, imports):
                add(Finding(raw=resolved, asset_type=AssetType.RELATED_MATERIAL,
                            algorithm=None,
                            library=self.kb.library_for_symbol(LANG, resolved)
                                    or resolved.split(".", 1)[0],
                            location=Location(file=path, line=line, symbol=resolved,
                                              snippet=snippet(line)),
                            evidence=f"network/external sink: {resolved}(...)",
                            is_sink=True, detector="js-treesitter", confidence=0.85,
                            notes="Outbound/external I/O — relevant for transport crypto."))

            # string-argument mining inside a known crypto module (the common case)
            top = resolved.split(".", 1)[0]
            if args is not None and self.kb.is_crypto_module(LANG, top):
                for s in {n.text for n in _walk(args) if n.type == "string"}:
                    val = _str_value_bytes(s)
                    if val.lower() in params._CURVES:    # 'P-384' / 'secp384r1' / createECDH(...)
                        # a bare curve is modeled as a neutral per-curve EC asset
                        # (EC-P384), NOT folded into a scheme — matches the corpus
                        # convention and avoids the 'P-256'->ECDSA-P256 alias.
                        ec = params.build_ec(val.lower(), primitive="key-agree", name="EC")
                        algo = self.kb.by_canonical(ec.canonical) or ec
                    else:
                        algo = self.kb.normalize(val)
                    if algo:
                        algo = self._refine_size(algo, args)   # read modulusLength (RSA)
                        add(Finding(raw=val, asset_type=AssetType.ALGORITHM, algorithm=algo,
                                    library=self.kb.is_crypto_module(LANG, top),
                                    location=Location(file=path, line=line, symbol=resolved,
                                                      snippet=snippet(line)),
                                    evidence=f"algorithm string '{val}' in {resolved}(...)",
                                    detector="js-treesitter", confidence=0.8,
                                    # algorithm (and size/mode) pinned by a source string literal
                                    confidence_level="literal"))

                # Node crypto algorithm sink: emit the inherent primitive (HMAC for
                # createHmac, PBKDF2 for pbkdf2, …) and, when the algorithm argument
                # is a variable rather than a literal, flag its class for in-file
                # data-flow recovery below.
                fname = resolved.split(".")[-1]
                sink = NODE_CRYPTO_SINKS.get(fname)
                if sink:
                    inherent, arg_class = sink
                    if inherent:
                        ia = self.kb.normalize(inherent)
                        if ia:
                            add(Finding(raw=fname, asset_type=AssetType.ALGORITHM, algorithm=ia,
                                        library=self.kb.is_crypto_module(LANG, top),
                                        location=Location(file=path, line=line, symbol=resolved,
                                                          snippet=snippet(line)),
                                        evidence=f"{ia.canonical} via {resolved}(...)",
                                        detector="js-treesitter", confidence=0.85,
                                        confidence_level="resolved"))
                    if arg_class and not any(n.type == "string" for n in _walk(args)):
                        need_dataflow.setdefault(arg_class, line)

            # distinctive Node-crypto sink reached via an unresolved wrapper module
            # (e.g. helpers.nodeCrypto.createECDH(curve)): recognize it by name so the
            # inherent primitive + a variable curve argument are still recovered.
            elif args is not None and resolved.split(".")[-1] in _DISTINCTIVE_SINKS:
                inherent, arg_class = NODE_CRYPTO_SINKS[resolved.split(".")[-1]]
                if inherent:
                    ia = self.kb.normalize(inherent)
                    if ia:
                        add(Finding(raw=resolved.split(".")[-1], asset_type=AssetType.ALGORITHM,
                                    algorithm=ia, library="Node.js crypto",
                                    location=Location(file=path, line=line, symbol=resolved,
                                                      snippet=snippet(line)),
                                    evidence=f"{ia.canonical} via {resolved}(...)",
                                    detector="js-treesitter", confidence=0.8,
                                    confidence_level="resolved"))
                if arg_class and not any(n.type == "string" for n in _walk(args)):
                    need_dataflow.setdefault(arg_class, line)

            # algorithm encoded in the import path / binding name (@noble/*, liboqs, mceliece…)
            if self.kb.is_algo_in_name(LANG, resolved):
                algo = self._algo_from_name(resolved)
                if algo:
                    add(Finding(raw=resolved.split(".")[-1], asset_type=AssetType.ALGORITHM,
                                algorithm=algo,
                                library=self.kb.crypto_module_for(LANG, resolved),
                                location=Location(file=path, line=line, symbol=resolved,
                                                  snippet=snippet(line)),
                                evidence=f"{algo.canonical} via {resolved}",
                                detector="js-treesitter", confidence=0.8))

        # In-file data-flow recovery: a crypto sink got its algorithm through a
        # variable (e.g. createCipheriv(options.algorithm)); resolve it from the
        # file's own algorithm string literals of the matching primitive class.
        if need_dataflow:
            self._dataflow_findings(tree, path, snippet, need_dataflow, add)

        # JWA identifier recognition (JOSE/JWT libraries that delegate the crypto).
        jose_ctx = any(m.replace("@", "").split("/")[0].split(".")[0] in JOSE_LIBS
                       for m in imports.values())
        self._jwa_findings(tree, path, snippet, add, jose_ctx)

        # KeyObject-API crypto: the asymmetric algorithm is in the runtime key, but
        # the code branches on `key.asymmetricKeyType` — recover it from that string.
        # Only where the file can do crypto with that key: reading the key type of a
        # peer's certificate over node:tls to classify it is an observation, not a use.
        if "asymmetricKeyType" in source and self._uses_node_crypto(imports, source):
            self._keytype_findings(tree, path, snippet, add)

        # EC curve names that live in config/OID tables rather than as a call
        # argument (e.g. fast-jwt's curve-OID map, node-jose's curve table) — mined
        # once the file is known to do EC crypto (incl. an 'ec' asymmetricKeyType).
        self._curve_findings(tree, path, snippet, findings, add)
        self._tls_option_findings(tree, path, snippet, imports, add)
        self._ecb_findings(tree, path, snippet, imports, findings, add)
        return findings

    def _ecb_findings(self, tree, path, snippet, imports, findings, add):
        """``CryptoJS.AES.encrypt(m, k, { mode: CryptoJS.mode.ECB })``: the options, not the
        cipher call, say that AES runs in ECB mode."""
        for node in _walk(tree.root_node):
            if node.type != "member_expression":
                continue
            resolved = self._resolve(self._flatten(node) or "", imports)
            if resolved not in ("crypto-js.mode.ECB", "crypto-js.default.mode.ECB"):
                continue
            cipher, parent = None, node.parent
            while parent is not None and cipher is None:
                if parent.type == "call_expression":
                    fn = self._flatten(parent.child_by_field_name("function"))
                    cipher = self._match_symbol(self._resolve(fn or "", imports))[1]
                parent = parent.parent
            level = "literal" if cipher else "resolved"
            if cipher is None and any(f.algorithm and f.algorithm.name == "AES" for f in findings):
                cipher = "AES"                  # the options are built apart from the call
            if cipher != "AES":
                continue
            line = node.start_point[0] + 1
            add(Finding(raw=resolved, asset_type=AssetType.ALGORITHM,
                        algorithm=self.kb.by_canonical("AES-ECB"), library="crypto-js",
                        location=Location(file=path, line=line, symbol=resolved,
                                          snippet=snippet(line)),
                        evidence=f"AES-ECB via {resolved}", detector="js-treesitter",
                        confidence=0.9, confidence_level=level))

    def _tls_option_findings(self, tree, path, snippet, imports, add):
        """Read Node TLS option objects: the protocol floor/ceiling (``minVersion:
        'TLSv1'``, ``secureProtocol: 'SSLv3_method'``), the key-exchange groups
        (``ecdhCurve: 'X25519MLKEM768:X25519'``) and the cipher list (``ciphers``).

        The version keys carry an unmistakable value, so they are read anywhere; groups and
        ciphers only in files that import a TLS-capable Node module."""
        tls_file = any(m.split(".", 1)[0] in _NODE_TLS_MODULES for m in imports.values())
        from .configs import _suite_algos  # local import: configs imports nothing of ours
        for key, val in _pairs(tree.root_node):
            if val.type not in ("string", "template_string"):
                continue
            text = _str_value_bytes(val.text)
            line = val.start_point[0] + 1
            loc = Location(file=path, line=line, symbol=f"tls-option:{key}",
                           snippet=snippet(line))
            if key in ("minVersion", "maxVersion", "secureProtocol"):
                canon = _TLS_OPTION_VERSIONS.get(text.lower())
                algo = self.kb.by_canonical(canon) if canon else None
                if algo is not None:
                    add(Finding(
                        raw=text, asset_type=AssetType.PROTOCOL, algorithm=algo,
                        library="Node.js tls", location=loc,
                        evidence=f"TLS option {key}: '{text}' -> {algo.canonical}",
                        detector="js-treesitter", confidence=0.9, confidence_level="literal"))
            elif tls_file and key in ("ecdhCurve", "ciphers"):
                for tok in re.split(r"[:,\s]+", text):
                    if not tok or tok[0] in "!-" or tok.lower() == "auto":
                        continue
                    low = tok.lower()
                    if key == "ecdhCurve" and low in params._CURVES:
                        ec = params.build_ec(low, primitive="key-agree", name="EC")
                        algos = [self.kb.by_canonical(ec.canonical) or ec]
                    elif key == "ecdhCurve":
                        algos = [a for a in self.kb.matches_in_name(tok)
                                 if a.family != "protocol" and a.name != "ECDSA"]
                    else:
                        algos = [a for a in _suite_algos(tok, self.kb) if a.family != "protocol"]
                    for algo in algos:
                        add(Finding(
                            raw=tok, asset_type=AssetType.ALGORITHM, algorithm=algo,
                            library="Node.js tls", location=loc,
                            evidence=f"TLS option {key} names '{tok}' -> {algo.canonical}",
                            detector="js-treesitter", confidence=0.85,
                            confidence_level="literal"))

    @staticmethod
    def _uses_node_crypto(imports: dict[str, str], source: str) -> bool:
        """True if the file imports Node's crypto module or calls a KeyObject operation."""
        if any(m.split(".", 1)[0] in _NODE_CRYPTO_MODULES for m in imports.values()):
            return True
        return bool(_KEYOBJECT_OPS.search(source))

    def _keytype_findings(self, tree, path, snippet, add):
        """Recover KeyObject-driven asymmetric crypto from `asymmetricKeyType` checks.

        The modern Node one-shot API (``createPrivateKey(pem)`` then
        ``sign(alg, m, { key })``) keeps the asymmetric algorithm in the key object,
        not in any call — but code routinely guards on it
        (``key.asymmetricKeyType !== 'rsa'``). Gated on the file referencing the
        ``asymmetricKeyType`` property, each known key-type string literal is mapped to
        its algorithm. ``'ec'`` pairs with the per-curve asset that `_curve_findings`
        then recovers from a sibling ``namedCurve`` check."""
        for n in _walk(tree.root_node):
            if n.type != "string":
                continue
            canon = KEY_TYPE_ALG.get(_str_value_bytes(n.text).lower())
            if not canon:
                continue
            algo = self.kb.by_canonical(canon)
            if algo is None:
                continue
            line = n.start_point[0] + 1
            add(Finding(
                raw=_str_value_bytes(n.text), asset_type=AssetType.ALGORITHM,
                algorithm=algo, library="Node.js crypto",
                location=Location(file=path, line=line, symbol=f"asymmetricKeyType:{canon}",
                                  snippet=snippet(line)),
                evidence=f"KeyObject.asymmetricKeyType '{_str_value_bytes(n.text)}' -> {algo.canonical}",
                detector="js-treesitter", confidence=0.7, confidence_level="resolved"))

    def _curve_findings(self, tree, path, snippet, findings, add):
        """Recover EC curves named only in config objects / lookup tables.

        Curve identifiers (`'P-256'`, `'prime256v1'`, `'secp384r1'`, …) frequently
        sit in an OID/curve table, never as a direct crypto-call argument. Gated on
        the file already exhibiting an EC scheme (an ECDSA/ECDH/EC finding — e.g.
        from a JWA `ES*` token or `createECDH`), so curve strings are only mined
        where the file genuinely does elliptic-curve crypto. Emitted as the neutral
        per-curve `EC-<curve>` at the cautious `name-only` confidence."""
        if not any(f.algorithm and f.algorithm.name in ("ECDSA", "ECDH", "EC")
                   for f in findings):
            return
        for n in _walk(tree.root_node):
            if n.type != "string":
                continue
            val = _str_value_bytes(n.text)
            if val.lower() not in params._CURVES:
                continue
            ec = params.build_ec(val.lower(), primitive="key-agree", name="EC")
            algo = self.kb.by_canonical(ec.canonical) or ec
            line = n.start_point[0] + 1
            add(Finding(
                raw=val, asset_type=AssetType.ALGORITHM, algorithm=algo, library=None,
                location=Location(file=path, line=line, symbol=f"curve:{val}",
                                  snippet=snippet(line)),
                evidence=f"EC curve '{val}' named in an in-file config/OID table",
                detector="js-treesitter", confidence=0.6, confidence_level="name-only"))

    def _dataflow_findings(self, tree, path, snippet, need_dataflow, add):
        """Recover a sink's variable algorithm argument from in-file string config.

        Best-effort intra-file data flow: when e.g. ``createCipheriv`` is called
        with ``options.algorithm`` (a variable), the concrete identifier still
        lives in the file as a string literal in a defaults/config object. Mine
        those literals, filtered to the primitive class the sink expects, and emit
        them at the cautious ``name-only`` confidence (resolved by heuristic, not
        observed as a direct literal argument)."""
        strings: dict[str, int] = {}
        for n in _walk(tree.root_node):
            if n.type == "string":
                strings.setdefault(_str_value_bytes(n.text), n.start_point[0] + 1)
        for arg_class in need_dataflow:
            prims = _SINK_CLASS_PRIMITIVES.get(arg_class, set())
            for val, vline in strings.items():
                algo = self.kb.normalize(val)
                if algo is None or algo.primitive not in prims:
                    continue
                add(Finding(
                    raw=val, asset_type=AssetType.ALGORITHM, algorithm=algo,
                    library="Node.js crypto",
                    location=Location(file=path, line=vline, symbol=f"data-flow:{val}",
                                      snippet=snippet(vline)),
                    evidence=f"algorithm '{val}' resolved from in-file configuration to a "
                             f"Node crypto {arg_class} sink",
                    detector="js-treesitter", confidence=0.6, confidence_level="name-only",
                    notes="Resolved by an intra-file data-flow heuristic (the sink's "
                          "algorithm argument was a variable); confidence reduced."))

    def _jwa_findings(self, tree, path, snippet, add, jose_ctx=False):
        """Recognize JWA algorithm identifiers (RFC 7518/8037) carried as strings.

        Libraries like node-jsonwebtoken keep only the JWA token (``RS256``) and
        delegate the crypto to a dependency, so the primitives never appear as a
        call into a crypto module. Each token deterministically entails primitives
        (``RS256`` = RSASSA-PKCS1-v1_5 + SHA-256). Precision guard: fire when the
        file carries at least two distinct JWA tokens, OR a single token when the
        file imports a JOSE/JWT library (e.g. a VAPID signer using only 'ES256')."""
        present: dict[str, int] = {}
        for n in _walk(tree.root_node):
            if n.type == "string":
                v = _str_value_bytes(n.text)
                if v in JWA_ALG and not _in_label_table(n):
                    present.setdefault(v, n.start_point[0] + 1)
        if not present or (len(present) < 2 and not jose_ctx):
            return
        for token, tline in present.items():
            for canon in JWA_ALG[token]:
                algo = self.kb.normalize(canon)
                if algo is None:
                    continue
                add(Finding(
                    raw=token, asset_type=AssetType.ALGORITHM, algorithm=algo,
                    library=None,
                    location=Location(file=path, line=tline, symbol=f"JWA:{token}",
                                      snippet=snippet(tline)),
                    evidence=f"JWA identifier '{token}' entails {algo.canonical} (RFC 7518/8037)",
                    detector="js-treesitter", confidence=0.7, confidence_level="resolved"))

    def _webcrypto_object_findings(self, tree, path, snippet, uses_webcrypto):
        """Mine WebCrypto AlgorithmIdentifier object literals: ``{ name: <algo>, … }``.

        Accepts an object literal when its ``name`` is a string that normalizes to
        a known algorithm AND either the object carries a WebCrypto-typical sibling
        key (``namedCurve``/``hash``/``modulusLength``/…) or the file uses WebCrypto
        — so unrelated ``{ name: '…' }`` config objects don't leak in. Emits the
        scheme asset, plus a neutral per-curve ``EC-<curve>`` asset for ``namedCurve``
        (matching the corpus convention) and an RSA size refinement for a literal
        ``modulusLength``."""
        out: list[Finding] = []
        for node in _walk(tree.root_node):
            if node.type != "object":
                continue
            pairs: dict[str, object] = {}
            for ch in node.named_children:
                if ch.type == "pair":
                    k = ch.child_by_field_name("key")
                    v = ch.child_by_field_name("value")
                    if k is not None and v is not None:
                        pairs[_keyname(k)] = v
            name_node = pairs.get("name")
            if name_node is None or name_node.type != "string":
                continue
            if not (uses_webcrypto or _WEBCRYPTO_KEYS & set(pairs)):
                continue
            name_val = _str_value(name_node)
            if name_val.lower() in params._CURVES:
                # a `name` that is itself a curve token (e.g. a curve-OID lookup
                # table `{ name: 'P-256', oid: [...] }`) is NOT a scheme name —
                # model it as the neutral per-curve EC asset, not ECDSA-P256.
                ec = params.build_ec(name_val.lower(), primitive="key-agree", name="EC")
                algo = self.kb.by_canonical(ec.canonical) or ec
            else:
                algo = self.kb.normalize(name_val)
            if algo is None:
                continue
            line = node.start_point[0] + 1
            # refine RSA modulusLength (literal only) and AES/EC where applicable
            ml = pairs.get("modulusLength")
            if algo.name == "RSA" and not algo.parameter_set and ml is not None \
                    and ml.type == "number":
                try:
                    r = params.build_rsa(int(ml.text.decode()))
                    algo = self.kb.by_canonical(r.canonical) or r
                except ValueError:
                    pass
            # a symmetric key length sits in a sibling `length`, not in the name:
            # `{ name: 'AES-GCM', length: 256 }` is AES-256-GCM, and the key size is
            # the security-relevant half of that statement
            ln = pairs.get("length")
            if algo.name == "AES" and not algo.parameter_set and algo.mode \
                    and ln is not None and ln.type == "number":
                sized = self.kb.normalize(f"AES-{ln.text.decode()}-{algo.mode}")
                if sized:
                    algo = sized
            out.append(Finding(
                raw=name_val, asset_type=AssetType.ALGORITHM, algorithm=algo,
                library=None,
                location=Location(file=path, line=line, symbol=f"WebCrypto:{name_val}",
                                  snippet=snippet(line)),
                evidence=f"WebCrypto algorithm descriptor {{ name: '{name_val}' }}",
                detector="js-treesitter", confidence=0.85, confidence_level="literal"))

            # neutral per-curve EC asset from `namedCurve` (e.g. 'P-384' -> EC-P384)
            nc = pairs.get("namedCurve")
            if nc is not None and nc.type == "string":
                curve = _str_value(nc).lower()
                if curve in params._CURVES:
                    ec = params.build_ec(curve, primitive="key-agree", name="EC")
                    ecalgo = self.kb.by_canonical(ec.canonical) or ec
                    out.append(Finding(
                        raw=_str_value(nc), asset_type=AssetType.ALGORITHM, algorithm=ecalgo,
                        library=None,
                        location=Location(file=path, line=line,
                                          symbol=f"WebCrypto:{ecalgo.canonical}",
                                          snippet=snippet(line)),
                        evidence=f"EC curve '{_str_value(nc)}' in WebCrypto descriptor",
                        detector="js-treesitter", confidence=0.85,
                        confidence_level="literal"))
        return out

    def _namespace_algo_findings(self, tree, path, snippet, imports):
        """A namespace *property* that names the algorithm but is never called here.

        The main loop only visits call expressions, which covers
        ``mod.slh_dsa_sha2_128f.keygen()``. But in these libraries the algorithm object is
        routinely handed around instead of called on the spot::

            const mod = await import('@noble/post-quantum/slh-dsa.js');
            return variant === '128s' ? mod.slh_dsa_sha2_128s : mod.slh_dsa_sha2_128f;

        The property access is then the only place the parameter set is ever written down,
        and the call happens later through a variable that names nothing. Restricted to the
        packages where the binding name *is* the algorithm (``algo_in_name``: @noble/*,
        liboqs-js, mceliece, …), so this stays a resolution rule and not a guess.
        """
        for node in _walk(tree.root_node):
            if node.type != "member_expression":
                continue
            parent = node.parent
            # only the outermost member of a chain, and never a call's callee — both are
            # already handled by the main loop, and emitting them again would double-count
            if parent is not None and (parent.type == "member_expression"
                                       or (parent.type == "call_expression"
                                           and parent.child_by_field_name("function") is node)):
                continue
            dotted = self._flatten(node)
            if not dotted:
                continue
            resolved = self._resolve(dotted, imports)
            if not self.kb.is_algo_in_name(LANG, resolved):
                continue
            algo = self._algo_from_name(resolved)
            if algo:
                line = node.start_point[0] + 1
                yield Finding(raw=resolved.split(".")[-1], asset_type=AssetType.ALGORITHM,
                              algorithm=algo,
                              library=self.kb.crypto_module_for(LANG, resolved),
                              location=Location(file=path, line=line, symbol=resolved,
                                                snippet=snippet(line)),
                              evidence=f"{algo.canonical} via {resolved}",
                              detector="js-treesitter", confidence=0.8)

    def _algo_from_name(self, resolved: str):
        """Normalize the segments of a resolved symbol (binding/property first, then
        module path) to find the algorithm. Falls back to camelCase tokenization only when
        no whole segment matches — and there over the longest contiguous token *run*, not
        single tokens: `createFrodoKEM1344AES` is FrodoKEM-1344-AES, and stopping at the
        first token that happens to resolve would report the bare family instead. Which
        parameter set a caller picked is the interesting part of a PQC finding."""
        segments = list(reversed(re.split(r"[./]+", resolved)))
        for seg in segments:                      # whole segment first: ml_dsa65 -> ML-DSA-65
            if seg.lower() in params._CURVES:     # @noble/curves/p256 -> neutral EC-P256
                ec = params.build_ec(seg.lower(), primitive="key-agree", name="EC")
                return self.kb.by_canonical(ec.canonical) or ec
            algo = self.kb.normalize(seg)
            if algo:
                return algo
        for seg in segments:                      # then finer tokens, first match wins
            hits = self.kb.matches_in_name(seg)
            if hits:
                return hits[0]
        return None

    # ------------------------------------------------------------------ #
    # import / require table
    # ------------------------------------------------------------------ #
    def _build_import_table(self, tree) -> dict[str, str]:
        table: dict[str, str] = {}
        for node in _walk(tree.root_node):
            if node.type == "variable_declarator":
                self._handle_require(node, table)
            elif node.type == "import_statement":
                self._handle_import(node, table)
        return table

    def _handle_require(self, decl, table: dict[str, str]) -> None:
        value = decl.child_by_field_name("value")
        name = decl.child_by_field_name("name")
        module = self._require_module(value)
        if not module or name is None:
            return
        if name.type == "identifier":
            table[name.text.decode()] = module
        elif name.type == "object_pattern":
            for ch in name.named_children:
                if ch.type == "shorthand_property_identifier_pattern":
                    local = ch.text.decode()
                    table[local] = f"{module}.{local}"
                elif ch.type == "pair_pattern":
                    key = ch.child_by_field_name("key")
                    val = ch.child_by_field_name("value")
                    if key is not None and val is not None:
                        table[val.text.decode()] = f"{module}.{key.text.decode()}"

    @staticmethod
    def _require_module(value) -> str | None:
        # unwrap `await import(...)`
        if value is not None and value.type == "await_expression":
            value = next((c for c in value.children if c.type == "call_expression"), None)
        if value is None or value.type != "call_expression":
            return None
        fn = value.child_by_field_name("function")
        args = value.child_by_field_name("arguments")
        if fn is None or args is None:
            return None
        # static require(...) or dynamic import(...)
        is_require = fn.type == "identifier" and fn.text == b"require"
        if not (is_require or fn.type == "import"):
            return None
        for c in args.named_children:
            if c.type == "string":
                return _str_value(c)
        return None

    def _handle_import(self, node, table: dict[str, str]) -> None:
        source = node.child_by_field_name("source")
        if source is None:
            return
        module = _str_value(source)
        for clause in node.children:
            if clause.type != "import_clause":
                continue
            for ch in clause.children:
                if ch.type == "identifier":                       # default import
                    table[ch.text.decode()] = module
                elif ch.type == "namespace_import":               # * as ns
                    for sub in ch.children:
                        if sub.type == "identifier":
                            table[sub.text.decode()] = module
                elif ch.type == "named_imports":
                    for spec in ch.named_children:
                        if spec.type != "import_specifier":
                            continue
                        nm = spec.child_by_field_name("name")
                        alias = spec.child_by_field_name("alias")
                        if nm is not None:
                            local = (alias or nm).text.decode()
                            table[local] = f"{module}.{nm.text.decode()}"

    # ------------------------------------------------------------------ #
    # resolution helpers
    # ------------------------------------------------------------------ #
    @staticmethod
    def _flatten(node) -> str | None:
        """Flatten an identifier / member_expression callee to a dotted string."""
        parts: list[str] = []
        cur = node
        while cur is not None and cur.type == "member_expression":
            prop = cur.child_by_field_name("property")
            if prop is None:
                return None
            parts.append(prop.text.decode())
            cur = cur.child_by_field_name("object")
        if cur is not None and cur.type == "identifier":
            parts.append(cur.text.decode())
            parts.reverse()
            return ".".join(parts)
        return None

    def _refine_size(self, algo, args):
        """Refine a generic RSA algorithm with its real ``modulusLength`` from the call.

        EC curves are NOT folded into the scheme here: a curve is emitted as a
        separate neutral ``EC-<curve>`` asset (see the string-arg miner and
        `_webcrypto_object_findings`), matching the Python detector and the
        ground-truth convention.
        """
        if algo is None or args is None:
            return algo
        if algo.name == "RSA" and not algo.parameter_set:
            bits = _number_for_key(args, "modulusLength")
            if bits:
                r = params.build_rsa(bits)
                return self.kb.by_canonical(r.canonical) or r
        # symmetric key size: `generateKey({ name: 'AES-GCM', length: 256 }, …)`. Kept in
        # step with the object-literal miner, which sees the same call — otherwise one path
        # reports AES-256-GCM and the other a bare AES-GCM for a single line of source.
        if algo.name == "AES" and not algo.parameter_set and algo.mode:
            bits = _number_for_key(args, "length")
            if bits:
                return self.kb.normalize(f"AES-{bits}-{algo.mode}") or algo
        return algo

    def _match_symbol(self, resolved: str) -> tuple[str | None, str | None]:
        """Return (symbol, canonical) for the longest known symbol prefix."""
        parts = resolved.split(".")
        for i in range(len(parts), 0, -1):
            cand = ".".join(parts[:i])
            canonical = self.kb.symbol_algorithm(LANG, cand)
            if canonical:
                return cand, canonical
        return None, None

    def _is_sink(self, dotted: str, resolved: str, imports: dict[str, str]) -> bool:
        """A call is a network sink when its exact symbol is a known global sink (`fetch`)
        or when it goes through an imported sink module. A local variable that merely
        shares a sink module's name (`ws.reduce(...)` over an array called `ws`) is not."""
        if resolved in self.kb.language(LANG).get("sinks", {}).get("symbols", []):
            return True
        parts = dotted.split(".")
        head = parts[1] if len(parts) > 1 and parts[0] in _GLOBALS else parts[0]
        return head in imports and self.kb.is_sink_symbol(LANG, resolved)

    @staticmethod
    def _resolve(dotted: str, imports: dict[str, str]) -> str:
        parts = dotted.split(".")
        if len(parts) > 1 and parts[0] in _GLOBALS:   # window.crypto.subtle -> crypto.subtle
            parts = parts[1:]
        if parts[0] in imports:
            return ".".join([imports[parts[0]], *parts[1:]])
        if parts[0] in _GLOBAL_LIBS:                   # CDN-loaded CryptoJS.MD5 -> crypto-js.MD5
            return ".".join([_GLOBAL_LIBS[parts[0]], *parts[1:]])
        return ".".join(parts)

    def _import_findings(self, imports: dict[str, str], path: str) -> list[Finding]:
        out: list[Finding] = []
        seen_libs: set[str] = set()
        for full in imports.values():
            lib = self.kb.crypto_module_for(LANG, full)
            if lib and lib not in seen_libs:
                seen_libs.add(lib)
                out.append(Finding(
                    raw=full, asset_type=AssetType.LIBRARY, algorithm=None, library=lib,
                    location=Location(file=path, line=1, symbol=full),
                    evidence=f"imports crypto library '{lib}' ({full})",
                    detector="js-treesitter", confidence=0.7,
                    notes="Library presence; not necessarily an active algorithm use."))
        return out


def _in_label_table(node) -> bool:
    """True if a string is a value in an object literal of display labels.

    Lookup tables that map codes to human-readable names (DNSSEC algorithm numbers to
    `'RSA/SHA-256'`, `'ECDSA P-256'`, `'Ed25519'`) carry JWA-looking tokens without any
    JOSE meaning. A sibling value with a space or a slash marks such a label table."""
    pair = node.parent
    if pair is None or pair.type != "pair" or pair.child_by_field_name("value") != node:
        return False
    obj = pair.parent
    if obj is None or obj.type != "object":
        return False
    for sib in obj.named_children:
        if sib.type != "pair" or sib == pair:
            continue
        val = sib.child_by_field_name("value")
        if val is not None and val.type == "string":
            text = _str_value_bytes(val.text)
            if " " in text or "/" in text:
                return True
    return False


def _str_value_bytes(raw: bytes) -> str:
    t = raw.decode("utf-8", "replace")
    return t[1:-1] if len(t) >= 2 and t[0] in _QUOTES else t


def _keyname(node) -> str:
    return node.text.decode("utf-8", "replace").strip("'\"`")


def _pairs(node):
    """Yield (key_name, value_node) for every object `pair` under `node`."""
    for n in _walk(node):
        if n.type == "pair":
            k = n.child_by_field_name("key")
            v = n.child_by_field_name("value")
            if k is not None and v is not None:
                yield _keyname(k), v


def _number_for_key(node, key: str):
    for kn, v in _pairs(node):
        if kn == key and v.type == "number":
            try:
                return int(v.text.decode())
            except ValueError:
                return None
    return None
