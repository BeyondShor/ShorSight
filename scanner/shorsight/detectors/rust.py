"""Semantic tree-sitter detector for Rust.

Rust crypto is **crate/type-name driven** (RustCrypto & friends): `use sha2::Sha256;`,
`Aes256Gcm::new(key)`, `RsaPrivateKey::new(rng, 2048)`, `p256::ecdsa::SigningKey`,
`ed25519_dalek::SigningKey`. The detector mines `use` paths and type names (the
algorithm sits in the crate/type), refines a key size from a literal call argument
(`RsaPrivateKey::new(_, 2048)` -> RSA-2048), and emits a confidence level — all gated
on the file actually using a known crypto crate.
"""
from __future__ import annotations

import re

import tree_sitter_rust as tsr
from tree_sitter import Language, Parser

from ..knowledge.base import KnowledgeBase
from ..model import AssetType, Finding, Location
from . import params
from .owner import LibraryOwner

LANG = "rust"

_ECB_TYPE = re.compile(r"(?:ecb::(?:Encryptor|Decryptor)|(?:block_modes::)?Ecb)\s*(?:::)?<\s*([\w:]+)")


def _walk(node):
    st = [node]
    while st:
        n = st.pop()
        yield n
        st.extend(n.children)


class RustDetector:
    def __init__(self, kb: KnowledgeBase):
        self.kb = kb
        self._parser = Parser(Language(tsr.language()))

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

        owner = LibraryOwner()

        def add(canon, line, raw, evidence, level="resolved", asset=AssetType.ALGORITHM,
                sink=False, library=None, hint=None):
            algo = self.kb.by_canonical(canon) if isinstance(canon, str) else canon
            key = (raw, line, algo.canonical if algo else None, asset, sink)
            if key in seen:
                return
            seen.add(key)
            if library is None and algo is not None:
                library = owner.resolve(hint)      # the crate that provides this algorithm
            findings.append(Finding(
                raw=raw, asset_type=asset, algorithm=algo, library=library,
                location=Location(file=path, line=line, snippet=snip(line)),
                evidence=evidence, is_sink=sink, detector="rust-treesitter",
                confidence=0.85, confidence_level=level))

        # Rust files routinely pull in several RustCrypto crates, so "the file uses one
        # library" is too coarse here: remember which crate each imported type came from
        # (`use sha2::Sha256;` -> Sha256 belongs to sha2) and attribute by that.
        type_owner: dict[str, str] = {}

        def emit(text, line, level, hint=None):
            hint = hint or type_owner.get(text.split("::")[-1])
            if text.lower() in params._CURVES:
                ec = params.build_ec(text.lower(), primitive="key-agree", name="EC")
                add(self.kb.by_canonical(ec.canonical) or ec, line, text[:48],
                    f"EC curve '{text[:24]}'", level=level, hint=hint)
                return
            cans = []
            for algo in self.kb.matches_in_name(text):
                cans.extend(params.neutralize_ec(algo))
            # a `Dh`-prefixed CamelCase type is a Diffie-Hellman *KEM* name
            # (`DhKem`, `DhP256HkdfSha256` = ECDH / X25519 KEM), not finite-field DH.
            if "DH" in cans and (re.search(r"Dh[A-Z0-9]", text)
                                 or any(c.startswith("EC-") or c in ("ECDSA", "ECDH")
                                        for c in cans)):
                cans = [c for c in cans if c != "DH"]
            for c in cans:
                add(c, line, text[:48], f"{c} via {text[:32]}", level=level, hint=hint)

        # ---- relevance: does the file use a known crypto crate?
        relevant = False
        for n in _walk(tree.root_node):
            if n.type == "use_declaration":
                txt = n.text.decode("utf-8", "replace")
                top = txt.replace("use ", "").split("::", 1)[0].strip().lstrip("{ ")
                if self.kb.crypto_module_for(LANG, top) or self.kb.is_crypto_module(LANG, top):
                    relevant = True
                    owner.add(self.kb.crypto_module_for(LANG, top))
                    add(None, n.start_point[0] + 1, top[:48], f"crypto crate '{top}'",
                        level="name-only", asset=AssetType.LIBRARY,
                        library=self.kb.crypto_module_for(LANG, top) or top)
                # mine the crate (a crypto crate) + Type names; skip lowercase
                # method/module segments (`diffie_hellman`) and non-crypto crates
                # (`tls_codec`) that would otherwise false-match via a token.
                for seg in txt.replace("use ", "").rstrip(";").replace("{", " ").replace("}", " ").split():
                    seg = seg.strip(", ")
                    crate = seg.split("::")[0]
                    is_crypto_crate = bool(self.kb.crypto_module_for(LANG, crate)
                                           or self.kb.is_crypto_module(LANG, crate))
                    crate_lib = self.kb.crypto_module_for(LANG, crate)
                    if crate_lib:
                        last = seg.split("::")[-1].strip(", ")
                        if last[:1].isupper():
                            type_owner.setdefault(last, crate_lib)
                    if is_crypto_crate or any(p[:1].isupper() for p in seg.split("::")):
                        emit(seg, n.start_point[0] + 1, "resolved", hint=crate_lib)
                if self.kb.is_sink_module(LANG, top):
                    add(None, n.start_point[0] + 1, top[:48], f"network crate '{top}'",
                        sink=True, level="name-only", asset=AssetType.RELATED_MATERIAL,
                        library=top)
        # pure-crypto libraries (RustCrypto, orion, ...) keep the algorithm in the
        # *module/file name* and import only sibling crate-internal modules, so the
        # `use`-crate gate above never fires. A filename that itself names an
        # algorithm (`argon2i.rs`, `chacha20poly1305.rs`) is a precise relevance +
        # emission signal (whole-token match, so `mode.rs`/`tag.rs` stay silent).
        stem = path.replace("\\", "/").rsplit("/", 1)[-1].rsplit(".", 1)[0]
        if self.kb.matches_in_name(stem):
            relevant = True
            emit(stem, 1, "name-only")
        if not relevant:
            return findings

        # ---- type names + call-argument key sizes
        for n in _walk(tree.root_node):
            if n.type in ("type_identifier", "scoped_type_identifier"):
                emit(n.text.decode("utf-8", "replace"), n.start_point[0] + 1, "resolved")
            elif n.type == "generic_type":
                # `ecb::Encryptor<aes::Aes128>`, older block-modes: `Ecb<Aes128, Pkcs7>`
                text = n.text.decode("utf-8", "replace")
                m = _ECB_TYPE.match(text)
                canon = params.aes_ecb(m.group(1)) if m else None
                if canon:
                    add(canon, n.start_point[0] + 1, text[:48], f"{canon} via {text[:32]}",
                        level="literal")
            elif n.type == "call_expression":
                self._handle_call(n, add, type_owner)

        # collapse generic placeholders when a sized variant of the same family exists
        self._dedup_sized(findings)
        return findings

    def _handle_call(self, node, add, type_owner=None):
        fn = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if fn is None:
            return
        name = fn.text.decode("utf-8", "replace")
        line = node.start_point[0] + 1
        # `RsaPrivateKey::new(...)` — the receiving type names the crate it was imported from
        hint = (type_owner or {}).get(name.split("::")[0])
        # RsaPrivateKey::new(rng, bits) / RsaPrivateKey::new_with_exp(...)
        if "Rsa" in name and "new" in name and args is not None:
            for a in _walk(args):
                if a.type == "integer_literal":
                    m = re.match(r"(\d[\d_]*)", a.text.decode())   # 3072, 3_072, 3072usize
                    bits = int(m.group(1).replace("_", "")) if m else 0
                    if bits in params.RSA_SIZES:
                        r = params.build_rsa(bits)
                        add(self.kb.by_canonical(r.canonical) or r, line, f"RSA-{bits}",
                            f"RSA-{bits} via {name}(...)", level="literal", hint=hint)

    @staticmethod
    def _dedup_sized(findings):
        names = {f.algorithm.canonical for f in findings if f.algorithm}
        drop = set()
        if any(c.startswith("RSA-") for c in names):
            drop.add("RSA")
        if any(c.startswith("AES-") and c.endswith("-GCM") and c != "AES-GCM" for c in names):
            drop.add("AES-GCM")
        if any(c.startswith("AES-") for c in names):     # a sized AES variant is present
            drop.add("AES")
        findings[:] = [f for f in findings
                       if not (f.algorithm and f.algorithm.canonical in drop)]
