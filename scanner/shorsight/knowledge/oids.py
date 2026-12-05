"""Resolve a raw X.509 algorithm OID to a knowledge-base algorithm.

Why this exists: ``cryptography`` can only *type* the key algorithms it implements. For
anything else ``Certificate.public_key()`` raises and ``signature_algorithm_oid._name`` is
``"Unknown OID"`` — so a post-quantum certificate would enter the inventory as a bare
``certificate`` asset carrying **no algorithms at all** (measured against a real ML-DSA-65
certificate). Reading the ``AlgorithmIdentifier`` OID instead is independent of the
library's algorithm support; the approach is borrowed from CZERTAINLY/OmniTrust
**CBOM-Lens**, which falls back to the ASN.1 structure where Go's standard library has no
PQC support (`docs/pqc-support.md` there).

Resolution has two tiers, in this order:

1. **this table** — *parameterised* algorithms whose many variants share a single knowledge-
   base entry (XMSS vs XMSS^MT), so no single OID could sit on that entry, plus OIDs whose
   X.509 meaning is more specific than the generic KB entry (HSS/LMS);
2. **the knowledge base** (:meth:`KnowledgeBase.by_oid`) — every algorithm that carries an
   authoritative OID of its own (RSA, ECDSA, Ed25519/Ed448, X25519/X448, DSA, ML-KEM,
   ML-DSA, **the twelve SLH-DSA parameter sets**, the SHA family, …).

Provenance of the assignments below (verified 2026-07-30):
  * **RFC 9802** — X.509 algorithm identifiers for HSS and XMSS: ``id-alg-hss-lms-hashsig``
    = 1.2.840.113549.1.9.16.3.17 (RFC 9708/8708), ``id-alg-xmss-hashsig`` = 1.3.6.1.5.5.7.6.34,
    ``id-alg-xmssmt-hashsig`` = 1.3.6.1.5.5.7.6.35.

**Deliberately not adopted.** CBOM-Lens additionally maps HQC to ``1.3.9999.6.1.{1,2,3}``.
The ``1.3.9999`` arc is an experimental prototype arc (liboqs), not a registered assignment,
and this knowledge base records authoritative OIDs only — see ``_oid_provenance`` in
``data/algorithms.json``. HQC therefore stays OID-less here, as it is in the KB.
"""
from __future__ import annotations

from dataclasses import replace

from ..model import CryptoAlgorithm

# dotted OID -> (knowledge-base canonical, exact parameter set as the standard spells it)
PARAMETERISED_OIDS: dict[str, tuple[str, str]] = {
    # SLH-DSA used to live here, because the twelve FIPS 205 parameter sets shared a single
    # KB entry that could not carry twelve OIDs. They are now twelve entries, each with its
    # own CSOR OID, so tier 2 resolves them — and it must, or a certificate would yield the
    # generic `SLH-DSA` while the same algorithm in source code yields `SLH-DSA-SHA2-128s`,
    # splitting one algorithm into two assets across the inventory, risk and policy views.
    # stateful hash-based signatures (RFC 9802). The HSS/LMS OID is shared by the KB's
    # LMS and HSS entries; in an X.509 SubjectPublicKeyInfo it identifies an *HSS* key.
    "1.2.840.113549.1.9.16.3.17": ("HSS", "HSS/LMS"),
    "1.3.6.1.5.5.7.6.34": ("XMSS", "XMSS"),
    "1.3.6.1.5.5.7.6.35": ("XMSS", "XMSS^MT"),
}


def resolve(oid: str | None, kb) -> tuple[CryptoAlgorithm, str] | None:
    """Map a dotted OID to ``(algorithm, parameter-set label)``, or ``None``.

    The returned algorithm carries the precise parameter set in ``parameter_set`` (so the
    CBOM emits ``parameterSetIdentifier`` even where the knowledge base keeps one entry for
    a whole family), while assessment and policy still key off the KB canonical.
    """
    if not oid:
        return None
    entry = PARAMETERISED_OIDS.get(oid)
    if entry is not None:
        algo = kb.by_canonical(entry[0])
        if algo is not None:
            label = entry[1]
            if label != algo.canonical:
                algo = replace(algo, parameter_set=label)
            return algo, label
    algo = kb.by_oid(oid)
    if algo is not None:
        return algo, algo.canonical
    return None
