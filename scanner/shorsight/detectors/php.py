"""Semantic tree-sitter detector for PHP.

PHP crypto is overwhelmingly **built-in functions** (no import): the algorithm sits
in the function *name* (`md5`, `sha1`, the `sodium_crypto_*` family) or in a *string
argument* (`openssl_encrypt($d, 'aes-256-gcm', …)`, `hash('sha256', …)`), or in a
*constant* (`password_hash($p, PASSWORD_ARGON2ID)`, `openssl_pkey_new([... =>
OPENSSL_KEYTYPE_RSA])`). The detector therefore recognizes crypto function calls
directly (their names are unambiguous, so no import-relevance gate is needed) and
mines their algorithm-bearing arguments. `use` statements add library detection for
phpseclib / Halite / lcobucci-jwt etc.
"""
from __future__ import annotations

import tree_sitter_php as tsphp
from tree_sitter import Language, Parser

from ..knowledge.base import KnowledgeBase
from ..model import AssetType, Finding, Location
from . import params

LANG = "php"

# built-in function -> (inherent algorithm canonical or None, arg class to mine)
PHP_FUNCS = {
    "md5": ("MD5", None), "sha1": ("SHA-1", None),
    "hash": (None, "hash"), "hash_file": (None, "hash"), "hash_init": (None, "hash"),
    "hash_hmac": ("HMAC", "hash"), "hash_hmac_file": ("HMAC", "hash"),
    "hash_pbkdf2": ("PBKDF2", "hash"),
    "openssl_encrypt": (None, "cipher"), "openssl_decrypt": (None, "cipher"),
    "openssl_digest": (None, "hash"),
    "openssl_sign": (None, "hash"), "openssl_verify": (None, "hash"),
    "crypt": ("crypt", None),
}
# sodium_crypto_* prefixes -> algorithm (longest prefix wins)
SODIUM = sorted([
    ("sodium_crypto_aead_aes256gcm", "AES-256-GCM"),
    ("sodium_crypto_aead_xchacha20poly1305", "ChaCha20-Poly1305"),
    ("sodium_crypto_aead_chacha20poly1305", "ChaCha20-Poly1305"),
    ("sodium_crypto_secretstream_xchacha20poly1305", "ChaCha20-Poly1305"),
    ("sodium_crypto_secretbox", "XSalsa20-Poly1305"),
    ("sodium_crypto_box_seal", "X25519"), ("sodium_crypto_box", "X25519"),
    ("sodium_crypto_kx", "X25519"), ("sodium_crypto_scalarmult", "X25519"),
    ("sodium_crypto_sign", "Ed25519"),
    ("sodium_crypto_pwhash", "Argon2"),
    ("sodium_crypto_generichash", "BLAKE2b"),
    ("sodium_crypto_auth", "HMAC"),
], key=lambda kv: -len(kv[0]))
# constants
PASSWORD_CONST = {
    "PASSWORD_BCRYPT": "bcrypt", "PASSWORD_DEFAULT": "bcrypt",
    "PASSWORD_ARGON2I": "Argon2", "PASSWORD_ARGON2ID": "Argon2",
}
KEYTYPE_CONST = {
    "OPENSSL_KEYTYPE_RSA": "RSA", "OPENSSL_KEYTYPE_EC": "ECDSA",
    "OPENSSL_KEYTYPE_DSA": "DSA", "OPENSSL_KEYTYPE_DH": "DH",
}
MCRYPT_CONST = {
    "MCRYPT_RIJNDAEL_128": "AES", "MCRYPT_RIJNDAEL_192": "AES", "MCRYPT_RIJNDAEL_256": "AES",
    "MCRYPT_3DES": "3DES", "MCRYPT_TRIPLEDES": "3DES", "MCRYPT_DES": "DES",
    "MCRYPT_BLOWFISH": "Blowfish", "MCRYPT_ARCFOUR": "RC4", "MCRYPT_RC4": "RC4",
}
# JWA (RFC 7518) tokens a PHP JOSE library (firebase/php-jwt, lcobucci) carries as
# strings in a $supported_algs map, reached via a variable -> decompose them.
JWA_TOKEN = {
    "HS256": ("HMAC", "SHA-256"), "HS384": ("HMAC", "SHA-384"), "HS512": ("HMAC", "SHA-512"),
    "RS256": ("RSA", "SHA-256"), "RS384": ("RSA", "SHA-384"), "RS512": ("RSA", "SHA-512"),
    "PS256": ("RSA", "SHA-256"), "PS384": ("RSA", "SHA-384"), "PS512": ("RSA", "SHA-512"),
    "ES256": ("ECDSA", "SHA-256"), "ES384": ("ECDSA", "SHA-384"), "ES512": ("ECDSA", "SHA-512"),
    "EdDSA": ("Ed25519", None),
}


def _walk(node):
    st = [node]
    while st:
        n = st.pop()
        yield n
        st.extend(n.children)


def _str(node) -> str:
    t = node.text.decode("utf-8", "replace")
    return t[1:-1] if len(t) >= 2 and t[0] in "\"'" else t


class PhpDetector:
    def __init__(self, kb: KnowledgeBase):
        self.kb = kb
        self._parser = Parser(Language(tsphp.language_php()))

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

        def add(canon, line, raw, evidence, level="resolved", asset=AssetType.ALGORITHM,
                sink=False, library=None):
            algo = self.kb.by_canonical(canon) if isinstance(canon, str) else canon
            if isinstance(canon, str) and algo is None:
                algo = self.kb.normalize(canon)
            key = (raw, line, algo.canonical if algo else None, asset, sink)
            if key in seen:
                return
            seen.add(key)
            findings.append(Finding(
                raw=raw, asset_type=asset, algorithm=algo, library=library,
                location=Location(file=path, line=line, snippet=snip(line)),
                evidence=evidence, is_sink=sink, detector="php-treesitter",
                confidence=0.9, confidence_level=level))

        def emit_matches(val, line, level="literal"):
            if val.lower() in params._CURVES:
                ec = params.build_ec(val.lower(), primitive="key-agree", name="EC")
                add(self.kb.by_canonical(ec.canonical) or ec, line, val[:48],
                    f"EC curve '{val[:24]}'", level=level)
                return
            for algo in self.kb.matches_in_name(val):
                for c in params.neutralize_ec(algo):
                    add(c, line, val[:48], f"{c} via '{val[:32]}'", level=level)

        for node in _walk(tree.root_node):
            t = node.type
            if t == "function_call_expression":
                self._handle_call(node, add, emit_matches)
            elif t in ("name", "constant"):
                txt = node.text.decode("utf-8", "replace")
                line = node.start_point[0] + 1
                if txt in PASSWORD_CONST:
                    add(PASSWORD_CONST[txt], line, txt, f"{PASSWORD_CONST[txt]} via {txt}")
                elif txt in KEYTYPE_CONST:
                    add(KEYTYPE_CONST[txt], line, txt, f"{KEYTYPE_CONST[txt]} via {txt}")
                elif txt in MCRYPT_CONST:
                    add(MCRYPT_CONST[txt], line, txt, f"{MCRYPT_CONST[txt]} via {txt} (legacy mcrypt)")
            elif t == "namespace_use_clause":
                qn = next((c for c in _walk(node) if c.type == "qualified_name"), None)
                if qn is not None:
                    self._handle_use(qn.text.decode("utf-8", "replace"),
                                     qn.start_point[0] + 1, add)
            elif t in ("class_declaration", "interface_declaration", "trait_declaration",
                       "enum_declaration", "enum_case"):
                # a class/enum named after an algorithm is a from-scratch implementation
                # (phpseclib `class RSA`) or an algorithm registry (`enum Algorithm {
                # case Sha256 = 'sha256'; }`). matches_in_name returns only crypto names.
                nm = node.child_by_field_name("name")
                if nm is not None:
                    # emit_matches routes a curve name (phpseclib `class secp384r1`)
                    # to the neutral EC-<curve> and otherwise uses matches_in_name.
                    emit_matches(nm.text.decode("utf-8", "replace"),
                                 nm.start_point[0] + 1, level="name-only")

        # Once the file is known to do crypto (a recognized function/constant/use),
        # also mine *every* string literal: JOSE/JWT libraries keep the algorithm in a
        # $supported_algs map reached through a variable ('ES256' => ['openssl','SHA256']),
        # and openssl/hash specs sit in class constants. JWA tokens decompose; otherwise
        # matches_in_name returns only crypto algorithms, so other strings are ignored.
        if findings:
            for node in _walk(tree.root_node):
                if node.type != "string":
                    continue
                val = _str(node)
                line = node.start_point[0] + 1
                if val in JWA_TOKEN:
                    for canon in JWA_TOKEN[val]:
                        if canon:
                            add(canon, line, val, f"{canon} via JWA '{val}'")
                # only mine plausible algorithm tokens — an error message like
                # 'OpenSSL unable to sign data' is prose, not a spec (and 'ssl' inside
                # 'OpenSSL' would otherwise mis-match TLS).
                elif " " not in val and len(val) <= 40:
                    emit_matches(val, line, level="resolved")
        return findings

    def _handle_call(self, node, add, emit_matches):
        fn = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if fn is None or fn.type != "name":
            return
        name = fn.text.decode("utf-8", "replace").lstrip("\\")
        line = node.start_point[0] + 1

        if name in PHP_FUNCS:
            inherent, arg_class = PHP_FUNCS[name]
            if inherent:
                add(inherent, line, name, f"{inherent} via {name}()")
            if arg_class and args is not None:
                for s in (n for n in _walk(args) if n.type == "string"):
                    emit_matches(_str(s), s.start_point[0] + 1)
            return
        for prefix, canon in SODIUM:
            if name.startswith(prefix):
                add(canon, line, name, f"{canon} via {name}()")
                return

    def _handle_use(self, path: str, line: int, add):
        lib = self.kb.crypto_module_for(LANG, path)
        if lib:
            add(None, line, path[:48], f"imports crypto library '{lib}'",
                level="name-only", asset=AssetType.LIBRARY, library=lib)
            for algo in self.kb.matches_in_name(path):
                add(algo.canonical, line, path[:48], f"{algo.canonical} via use {path}",
                    level="name-only", library=lib)
        if self.kb.is_sink_module(LANG, path):
            add(None, line, path[:48], f"network module '{path}'", sink=True,
                level="name-only", asset=AssetType.RELATED_MATERIAL, library=lib or path)
