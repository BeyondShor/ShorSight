"""Semantic tree-sitter detector for C++.

C++ uses the C crypto APIs (OpenSSL/libsodium/mbedTLS — see :mod:`.c`) *and* C++-native
type-name libraries: Crypto++ (``CryptoPP::SHA256``, ``GCM_Mode<AES>``) and Botan
(``Botan::RSA_PrivateKey``, ``Botan::SHA_256``). It reuses the C-family detector and additionally
mines ``type_identifier`` / ``namespace_identifier`` nodes where those libraries carry the algorithm.
"""
from __future__ import annotations

from ..knowledge.base import KnowledgeBase
from .c import _CFamilyDetector, _walk


class CppDetector(_CFamilyDetector):
    LANG = "cpp"

    def __init__(self, kb: KnowledgeBase):
        import tree_sitter_cpp as tsp
        super().__init__(kb, tsp.language())

    def _extra_names(self, root):
        # Crypto++ / Botan put the algorithm in a type or namespace name
        # (CryptoPP::AES, Botan::RSA_PrivateKey, SHA256, GCM_Mode<AES>).
        for n in _walk(root):
            if n.type in ("type_identifier", "namespace_identifier"):
                txt = n.text.decode("utf-8", "replace")
                if txt[:1].isupper() or any(ch.isdigit() for ch in txt):
                    yield txt, n.start_point[0] + 1
