"""Semantic tree-sitter detector for C (and the shared base for C++).

C crypto is **function-/macro-name driven** — the algorithm sits in the called function or a
macro constant, gated on an ``#include`` of a crypto header:

  * OpenSSL: ``EVP_sha256()``, ``EVP_aes_256_gcm()``, ``SHA256(...)``, ``RSA_new()``,
    ``DH_generate_key()`` (finite-field DH), ``ECDH_compute_key()``,
    ``EC_KEY_new_by_curve_name(NID_secp384r1)``, ``EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048)``
  * libsodium: ``crypto_secretbox_easy`` (XSalsa20-Poly1305), ``crypto_box`` (X25519),
    ``crypto_sign`` (Ed25519), ``crypto_aead_chacha20poly1305_*``, ``crypto_pwhash`` (Argon2),
    ``crypto_generichash`` (BLAKE2b)
  * mbedTLS / wolfSSL: ``mbedtls_sha256``, ``wc_Sha256Hash``, ``MBEDTLS_MD_SHA256``

The detector mines call-function identifiers and macro-style identifiers, resolves a curve from a
``NID_*`` / curve token, and refines an RSA key size from a call literal.
"""
from __future__ import annotations

import re

from tree_sitter import Language, Parser

from ..knowledge.base import KnowledgeBase
from ..model import AssetType, Finding, Location
from . import params
from .owner import LibraryOwner

_RSA_SIZES = {512, 768, 1024, 1536, 2048, 3072, 4096, 7680, 8192, 15360, 16384}

# libsodium `crypto_*` family (no `sodium_` prefix in C) -> algorithm (longest prefix wins)
LIBSODIUM = sorted([
    ("crypto_aead_aes256gcm", "AES-256-GCM"),
    ("crypto_aead_aegis256", "AEGIS-256"),
    ("crypto_aead_aegis128l", "AEGIS-128L"),
    ("crypto_aead_xchacha20poly1305", "ChaCha20-Poly1305"),
    ("crypto_aead_chacha20poly1305", "ChaCha20-Poly1305"),
    ("crypto_secretstream_xchacha20poly1305", "ChaCha20-Poly1305"),
    ("crypto_stream_xchacha20", "ChaCha20-Poly1305"),
    ("crypto_stream_chacha20", "ChaCha20-Poly1305"),
    ("crypto_stream_salsa20", "Salsa20"),
    ("crypto_secretbox", "XSalsa20-Poly1305"),
    ("crypto_box_seal", "X25519"), ("crypto_box", "X25519"),
    ("crypto_kx", "X25519"), ("crypto_scalarmult", "X25519"),
    ("crypto_sign", "Ed25519"),
    ("crypto_pwhash_scryptsalsa208sha256", "scrypt"),
    ("crypto_pwhash", "Argon2"),
    ("crypto_generichash", "BLAKE2b"),
    ("crypto_onetimeauth", "Poly1305"),
    ("crypto_auth", "HMAC"),
    ("crypto_hash_sha512", "SHA-512"), ("crypto_hash_sha256", "SHA-256"),
], key=lambda kv: -len(kv[0]))


def _walk(node):
    st = [node]
    while st:
        n = st.pop()
        yield n
        st.extend(n.children)


class _CFamilyDetector:
    """Shared C/C++ logic; subclasses set LANG + the tree-sitter grammar."""
    LANG = "c"

    def __init__(self, kb: KnowledgeBase, grammar):
        self.kb = kb
        self._parser = Parser(Language(grammar))

    # -- subclass hook: yield (text, line) for language-specific name sites (C++ types) --
    def _extra_names(self, root):
        return ()

    def scan(self, path: str, source: str) -> list[Finding]:
        try:
            tree = self._parser.parse(source.encode("utf-8", "replace"))
        except (ValueError, RuntimeError):
            return []
        lines = source.splitlines()
        findings: list[Finding] = []
        seen: set = set()
        LANG = self.LANG

        def snip(line: int) -> str:
            return lines[line - 1].strip() if 0 < line <= len(lines) else ""

        owner = LibraryOwner()

        def add(canon, line, raw, evidence, level="resolved", asset=AssetType.ALGORITHM,
                sink=False, library=None, conf=0.85, hint=None):
            algo = self.kb.by_canonical(canon) if isinstance(canon, str) else canon
            key = (raw, line, algo.canonical if algo else None, asset, sink)
            if key in seen:
                return
            seen.add(key)
            if library is None and algo is not None:
                library = owner.resolve(hint)      # which library provides this algorithm
            findings.append(Finding(
                raw=raw, asset_type=asset, algorithm=algo, library=library,
                location=Location(file=path, line=line, snippet=snip(line)),
                evidence=evidence, is_sink=sink, detector=f"{LANG}-treesitter",
                confidence=conf, confidence_level=level))

        def emit_curve(token, line, level="resolved"):
            ec = params.build_ec(token, primitive="key-agree", name="EC")
            add(self.kb.by_canonical(ec.canonical) or ec, line, token[:48],
                f"EC curve '{token[:24]}'", level=level)

        def emit_name(text, line, level="name-only"):
            low = text.lower()
            # `*_NO_<algo>` is a *negative* build flag (OPENSSL_NO_DES = DES disabled),
            # not a use of the algorithm — never mine it.
            if "_no_" in low:
                return
            # `arc4random*` is the BSD CSPRNG (ChaCha20-based today), not the RC4 cipher.
            if "arc4random" in low:
                return
            for prefix, canon in LIBSODIUM:            # libsodium crypto_* family
                if low.startswith(prefix):
                    add(canon, line, text[:48], f"{canon} via {text[:32]}()", level="resolved",
                        hint="libsodium")                # the prefix names its own owner
                    return
            toks = re.split(r"[^a-z0-9]+", low)
            curve_toks = [t for t in toks if t in params._CURVES]
            if low.startswith("nid_") and curve_toks:  # a NID_* macro names a bare curve
                for cv in curve_toks:
                    emit_curve(cv, line, level)
                return
            cans = []
            for algo in self.kb.matches_in_name(text):
                cans.extend(params.neutralize_ec(algo))
            for cv in curve_toks:                       # curves matches_in_name doesn't alias
                ec = params.build_ec(cv, primitive="key-agree", name="EC")
                cans.append(ec.canonical)
            # Windows CNG (BCryptGenRandom / BCRYPT_*) is the Win32 RNG/crypto API, not
            # the bcrypt password hash; real bcrypt is the lowercase `bcrypt_*` form.
            if "bcrypt" in cans and (re.match(r"N?BCrypt[A-Z]", text)
                                     or "BCRYPT_" in text or "NCRYPT_" in text):
                cans = [c for c in cans if c != "bcrypt"]
            # `crypto_dh_x25519` (NaCl) is *elliptic-curve* DH (X25519), not finite-field
            # DH — drop DH when a curve/X25519 co-occurs in the same name. OpenSSL
            # `DH_generate_key` yields DH alone and is kept.
            if "DH" in cans and any(c.startswith(("X25519", "X448", "EC-"))
                                    or c in ("ECDH", "ECDSA") for c in cans):
                cans = [c for c in cans if c != "DH"]
            for c in dict.fromkeys(cans):
                add(c, line, text[:48], f"{c} via {text[:32]}", level=level)

        # ---- relevance: an #include of a crypto header
        relevant = False
        for n in _walk(tree.root_node):
            if n.type == "preproc_include":
                inc = n.text.decode("utf-8", "replace")
                m = re.search(r'[<"]([^>"]+)[>"]', inc)
                if not m:
                    continue
                header = m.group(1)
                top = re.split(r"[/.]", header)[0]
                lib = self.kb.crypto_module_for(LANG, top) or self.kb.crypto_module_for(LANG, header)
                if lib:
                    relevant = True
                    owner.add(lib)
                    add(None, n.start_point[0] + 1, header[:60], f"includes crypto header '{header}'",
                        level="name-only", asset=AssetType.LIBRARY, library=lib, conf=0.7)
                if self.kb.is_sink_module(LANG, header) or self.kb.is_sink_module(LANG, top):
                    add(None, n.start_point[0] + 1, header[:60], f"network header '{header}'",
                        sink=True, level="name-only", asset=AssetType.RELATED_MATERIAL, library=top)
        include_relevant = relevant

        # ---- function calls + macro identifiers + key sizes
        for n in _walk(tree.root_node):
            if n.type == "call_expression":
                fn = n.child_by_field_name("function")
                if fn is not None and fn.type == "identifier":
                    emit_name(fn.text.decode("utf-8", "replace"), fn.start_point[0] + 1, "resolved")
                self._rsa_size(n, add)
            elif n.type == "identifier":
                txt = n.text.decode("utf-8", "replace")
                # macro/constant style only (UPPER_CASE or has a digit) — skip plain vars
                if txt[:1].isupper() or any(ch.isdigit() for ch in txt):
                    emit_name(txt, n.start_point[0] + 1, "name-only")
            elif n.type == "string_literal":
                # protocol code names algorithms in strings ("chacha20-poly1305@openssh.com",
                # "diffie-hellman-group14-sha256", "ecdsa-sha2-nistp256"). Mine single tokens
                # only (no spaces) so prose/log strings can't false-match.
                val = n.text.decode("utf-8", "replace").strip('"')
                if val and " " not in val and len(val) <= 48:
                    emit_name(val, n.start_point[0] + 1, "resolved")
        for text, line in self._extra_names(tree.root_node):
            emit_name(text, line, "name-only")

        # relevance: a crypto #include, OR a dense cluster of algorithm names (a
        # protocol/cipher-table file like openssh `cipher.c` whose only crypto
        # `#include` is a local compat wrapper). Mirrors the Go density guard.
        distinct = {f.algorithm.canonical for f in findings
                    if f.algorithm and f.asset_type == AssetType.ALGORITHM}
        if not include_relevant and len(distinct) < 3:
            return [f for f in findings if f.is_sink]

        self._dedup_sized(findings)
        return findings

    def _rsa_size(self, node, add):
        text = node.text.decode("utf-8", "replace")
        if "rsa" not in text.lower():
            return
        args = node.child_by_field_name("arguments")
        if args is None:
            return
        line = node.start_point[0] + 1
        for a in _walk(args):
            if a.type == "number_literal":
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


class CDetector(_CFamilyDetector):
    LANG = "c"

    def __init__(self, kb: KnowledgeBase):
        import tree_sitter_c as tsc
        super().__init__(kb, tsc.language())
