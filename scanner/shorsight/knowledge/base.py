"""Loads the JSON knowledge base and provides lookup + normalization.

Normalization strategy (the core of "AES-256-GCM == aes256gcm"):
    1. lower-case the raw token
    2. strip everything that is not a letter or digit
    3. look the result up in an index built from every algorithm's
       `canonical` spelling plus all its `aliases`.

This makes separators (`-`, `_`, spaces, dots) irrelevant while keeping key
sizes and modes significant, which is exactly the equivalence we want.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from importlib import resources

from ..model import ClassicalStatus, CryptoAlgorithm, QuantumStatus

_NON_ALNUM = re.compile(r"[^a-z0-9]+")
# tokenize an identifier on separators + camelCase + digit boundaries
_CAMEL = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")


def _norm_key(token: str) -> str:
    """Reduce a raw token to its separator-insensitive comparison key."""
    return _NON_ALNUM.sub("", token.lower())


_MAX_NAME_PARTS = 16


def _name_tokens(name: str) -> list:
    out = []
    for chunk in re.split(r"[^A-Za-z0-9]+", name):
        out.extend(_CAMEL.findall(chunk))
    return out


def _prefix_hit(value: str, key: str) -> bool:
    """True if `key` is `value` or a package/path prefix of it (., /, ::, \\ separators)."""
    return value == key or any(value.startswith(key + s) for s in (".", "/", "::", "\\"))


class KnowledgeBase:
    def __init__(self, algorithms: dict, libraries: dict, cwes: dict | None = None):
        self._raw_algorithms = algorithms.get("algorithms", [])
        # date of the last reviewed change to the knowledge base (algorithms, libraries,
        # policy); stamped into every CBOM as crypto:knowledgeBaseRevision
        self.revision: str = algorithms.get("_revision", "")
        self._libraries = libraries
        self._cwes = (cwes or {}).get("cwes", {})

        # canonical -> CryptoAlgorithm
        self._by_canonical: dict[str, CryptoAlgorithm] = {}
        # normalized alias key -> canonical
        self._alias_index: dict[str, str] = {}
        # dotted OID -> canonical (first entry wins; a few OIDs are shared, e.g. every
        # RSA size uses rsaEncryption, so the generic entry must come first in the data)
        self._oid_index: dict[str, str] = {}

        for entry in self._raw_algorithms:
            algo = CryptoAlgorithm(
                canonical=entry["canonical"],
                name=entry.get("name", entry["canonical"]),
                primitive=entry.get("primitive", "unknown"),
                parameter_set=entry.get("parameter_set"),
                mode=entry.get("mode"),
                family=entry.get("family", "unknown"),
                classical=ClassicalStatus(entry.get("classical", "unknown")),
                quantum=QuantumStatus(entry.get("quantum", "unknown")),
                rationale=entry.get("rationale", ""),
                cwe=list(entry.get("cwe", [])),
                nist_quantum_level=entry.get("nist_quantum_level"),
                oid=entry.get("oid"),
                components=list(entry.get("components", [])),
            )
            self._by_canonical[algo.canonical] = algo
            if algo.oid:
                self._oid_index.setdefault(algo.oid, algo.canonical)
            # `name_match: false` keeps an entry resolvable by explicit symbol mapping
            # (by_canonical) but OUT of the name/alias index, so the greedy
            # identifier/string matcher never infers it from a bare token. Used for
            # short, ambiguous canonicals like generic "EC" (the token "ec" would
            # otherwise false-match countless identifiers).
            if entry.get("name_match", True):
                keys = {algo.canonical, *entry.get("aliases", [])}
                for k in keys:
                    self._alias_index[_norm_key(k)] = algo.canonical

    # ----- construction -------------------------------------------------
    @classmethod
    def load(cls) -> KnowledgeBase:
        """Load the bundled knowledge base shipped inside the package."""
        data_pkg = "shorsight.knowledge.data"
        algorithms = json.loads(
            resources.files(data_pkg).joinpath("algorithms.json").read_text("utf-8")
        )
        libraries = json.loads(
            resources.files(data_pkg).joinpath("libraries.json").read_text("utf-8")
        )
        cwes = json.loads(
            resources.files(data_pkg).joinpath("cwe.json").read_text("utf-8")
        )
        return cls(algorithms, libraries, cwes)

    # ----- algorithm lookup ---------------------------------------------
    def by_canonical(self, canonical: str) -> CryptoAlgorithm | None:
        return self._by_canonical.get(canonical)

    def by_oid(self, oid: str) -> CryptoAlgorithm | None:
        """Look an algorithm up by its dotted ASN.1 OID.

        The way in for artefacts that identify crypto by OID rather than by name — X.509
        ``AlgorithmIdentifier``s whose key type the parsing library cannot model (see
        :mod:`shorsight.knowledge.oids`). Only *authoritative* OIDs are indexed; where a
        family shares one OID (all RSA sizes use ``rsaEncryption``) the generic entry wins,
        since the OID alone carries no key size."""
        canonical = self._oid_index.get((oid or "").strip())
        return self._by_canonical.get(canonical) if canonical else None

    def normalize(self, raw: str) -> CryptoAlgorithm | None:
        """Map an arbitrary raw crypto string to a known algorithm, or None."""
        canonical = self._alias_index.get(_norm_key(raw))
        return self._by_canonical.get(canonical) if canonical else None

    # ----- library catalog ----------------------------------------------
    def languages(self) -> list[str]:
        """The language catalogs, in file order (deterministic tie-breaking)."""
        return [k for k in self._libraries if not k.startswith("_")]

    def language(self, lang: str) -> dict:
        return self._libraries.get(lang, {})

    def symbol_value(self, lang: str, dotted: str):
        """Raw symbol mapping: a canonical str (fixed) or a dict (parametric)."""
        return self.language(lang).get("symbols", {}).get(dotted)

    def symbol_algorithm(self, lang: str, dotted: str) -> str | None:
        """Return the fixed algorithm canonical for a symbol (None if parametric)."""
        value = self.symbol_value(lang, dotted)
        return value if isinstance(value, str) else None

    def is_crypto_module(self, lang: str, top_module: str) -> str | None:
        """Return the human library name if `top_module` is a known crypto module."""
        return self.language(lang).get("crypto_modules", {}).get(top_module)

    def method_algorithms(self, lang: str) -> dict:
        """Distinctive *method names* that imply an algorithm regardless of the receiver
        object (e.g. pyOpenSSL ``context.set_tmp_ecdh`` -> ECDH). Each maps to
        ``{"algo": canonical, "module": gating-module}``; the detector only emits the
        finding when the file actually imports that module, keeping false positives near
        zero for names that cannot be resolved through the import table (instance methods)."""
        return self.language(lang).get("method_algorithms", {})

    def crypto_module_for(self, lang: str, dotted: str) -> str | None:
        """Library name for a resolved path, matching the longest module prefix.

        Handles scoped/sub-path packages (e.g. ``@noble/post-quantum/ml-dsa.js``)
        that the plain top-segment lookup cannot.
        """
        mods = self.language(lang).get("crypto_modules", {})
        best = None
        for key, disp in mods.items():
            if _prefix_hit(dotted, key) and (best is None or len(key) > len(best[0])):
                best = (key, disp)
        return best[1] if best else mods.get(dotted.split(".", 1)[0])

    def algo_in_name(self, lang: str) -> list:
        return self.language(lang).get("algo_in_name", [])

    def is_algo_in_name(self, lang: str, dotted: str) -> bool:
        """True if `dotted` resolves into a package that encodes algorithms in names."""
        return any(dotted == p or dotted.startswith((p + "/", p + "."))
                   for p in self.algo_in_name(lang))

    def library_for_symbol(self, lang: str, dotted: str) -> str | None:
        """Best-effort owning library name for a dotted symbol."""
        modules = self.language(lang).get("crypto_modules", {})
        top = dotted.split(".", 1)[0]
        return modules.get(top)

    def is_sink_symbol(self, lang: str, dotted: str) -> bool:
        sinks = self.language(lang).get("sinks", {})
        if dotted in sinks.get("symbols", []):
            return True
        top = dotted.split(".", 1)[0]
        two = ".".join(dotted.split(".")[:2])
        mods = sinks.get("modules", [])
        return top in mods or two in mods

    def is_sink_module(self, lang: str, module: str) -> bool:
        sinks = self.language(lang).get("sinks", {})
        mods = sinks.get("modules", [])
        top = module.split(".", 1)[0]
        return module in mods or top in mods or any(_prefix_hit(module, k) for k in mods)

    def matches_in_name(self, name: str) -> list:
        """Find every algorithm whose alias is a contiguous token-run in `name`.

        Greedy, non-overlapping, longest-match-first over tokens split on
        separators and camelCase. Recognizes e.g. ``EVP_aes_256_gcm`` ->
        AES-256-GCM, ``Sha256`` -> SHA-256, ``SHA256withRSA`` -> [SHA-256, RSA],
        ``crypto/sha256`` -> SHA-256, ``Aes256Gcm`` -> AES-256-GCM.
        """
        parts = _name_tokens(name)
        out, seen, i = [], set(), 0
        while i < len(parts):
            canon, adv, joined = None, 1, ""
            # no algorithm name has more parts; without the bound a megabyte-long string
            # literal (generated code) takes quadratic time, in practice forever
            for k in range(i, min(i + _MAX_NAME_PARTS, len(parts))):
                joined += parts[k]
                hit = self._alias_index.get(_norm_key(joined))
                if hit:
                    canon, adv = hit, k - i + 1      # remember the longest match
            if canon:
                if canon not in seen:
                    seen.add(canon)
                    algo = self._by_canonical.get(canon)
                    if algo:
                        out.append(algo)
                i += adv
            else:
                i += 1
        return out

    # ----- assessment metadata ------------------------------------------
    def cwe(self, cwe_id: str) -> dict | None:
        """Resolve a 'CWE-###' id to its curated detail, or None."""
        return self._cwes.get(cwe_id)

    def package_meta(self, lang: str, library: str) -> dict | None:
        """PyPI/CPE metadata for a detected library display name."""
        return self.language(lang).get("package_meta", {}).get(library)

    def package_identities(self):
        """Yield ``(language, library, ecosystem, package_names, cpe_product)`` for every
        catalogued library that has a package identity.

        The forward direction (library -> package) is what the CVE assessment needs; this
        exposes the same data so callers can build the *reverse* index (package -> library),
        which is what reading an installed package database requires."""
        for lang in self.languages():
            for library, meta in (self.language(lang).get("package_meta") or {}).items():
                ecosystem = meta.get("ecosystem") or next(
                    (k for k in ("pypi", "npm") if meta.get(k)), "")
                packages = (meta.get("packages")
                            or ([meta["package"]] if meta.get("package") else [])
                            or [meta[k] for k in ("pypi", "npm") if meta.get(k)])
                yield lang, library, ecosystem, [p for p in packages if p], \
                    meta.get("cpe_product", "")

    def os_package_library(self, package: str) -> str | None:
        """The library display name an OS package provides, or None if it is not crypto.

        Distributions rename upstream libraries (OpenSSL ships as ``openssl-libs`` on
        Fedora, ``libssl3`` on Debian, ``libcrypto3`` on Alpine), so container-image scans
        resolve the *package* name through one shared table (``_os_packages``) and then
        continue through the normal per-language ``package_meta`` path."""
        return self._libraries.get("_os_packages", {}).get((package or "").strip().lower())

    def os_package_identity(self, package: str) -> tuple[str, str, str, str] | None:
        """``(library, ecosystem, package_name, cpe_product)`` for an OS package name.

        The package name is what the CVE backend is queried with, so the version read from
        the distribution's database ends up on the same key the assessment looks up."""
        library = self.os_package_library(package)
        if not library:
            return None
        for lang in self.languages():
            meta = self.package_meta(lang, library)
            if not meta:
                continue
            ecosystem = meta.get("ecosystem") or next(
                (k for k in ("pypi", "npm") if meta.get(k)), "")
            packages = (meta.get("packages")
                        or ([meta["package"]] if meta.get("package") else [])
                        or [meta[k] for k in ("pypi", "npm") if meta.get(k)])
            if ecosystem and packages:
                return library, ecosystem, packages[0], meta.get("cpe_product", "")
        return library, "", "", ""

    def is_algo_in_path(self, lang: str, top_module: str) -> bool:
        """True if this library encodes the algorithm in the module path (PQC libs)."""
        return top_module in self.language(lang).get("algo_in_path", [])


@lru_cache(maxsize=1)
def default_knowledge_base() -> KnowledgeBase:
    """Cached singleton for the bundled knowledge base."""
    return KnowledgeBase.load()
