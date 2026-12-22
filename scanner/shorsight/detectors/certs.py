"""X.509 certificate parser (crypto beyond source code).

A real organisation's crypto lives largely *outside* application source: TLS server
certs, CA bundles, client certs. This reads ``.pem``/``.crt``/``.cer``/``.der`` files and
turns each certificate into inventory findings — the **public-key algorithm**
(RSA-2048 / EC-P256 / Ed25519 …, the quantum-relevant asset) and the **signature
algorithm** (e.g. ``sha256WithRSAEncryption`` ⇒ SHA-256 + RSA) — carrying the subject and
validity in the snippet so an expired or weak cert is visible in the inventory.

Needs the optional ``cryptography`` dependency (``pip install 'shorsight[certs]'``); without
it the parser is silently inert, so the core stays dependency-light.
"""
from __future__ import annotations

import contextlib
import warnings
from datetime import datetime, timezone

from ..knowledge import oids
from ..knowledge.base import KnowledgeBase
from ..model import AssetType, Finding, Location
from . import params

try:
    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
    _HAS_CRYPTOGRAPHY = True
    # legacy/test certs only emit deprecation noise; we read public metadata only
    with contextlib.suppress(ImportError):
        from cryptography.utils import CryptographyDeprecationWarning
        warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)
except ImportError:                                    # optional extra
    _HAS_CRYPTOGRAPHY = False

CERT_EXTENSIONS = {".pem", ".crt", ".cer", ".der"}


def _split_pem(data: bytes) -> list[bytes]:
    """Yield each ``-----BEGIN CERTIFICATE-----`` block (a bundle may hold many)."""
    blocks, marker = [], b"-----BEGIN CERTIFICATE-----"
    if marker not in data:
        return []
    parts = data.split(marker)[1:]
    for p in parts:
        end = p.find(b"-----END CERTIFICATE-----")
        if end != -1:
            blocks.append(marker + p[:end] + b"-----END CERTIFICATE-----\n")
    return blocks


def _load_certs(data: bytes) -> list:
    """Parse one PEM bundle or a single DER cert into x509.Certificate objects."""
    certs = []
    # legacy/test certs trigger CryptographyDeprecationWarning (e.g. NULL sig params);
    # we only read public metadata, so keep the scan output clean.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for block in _split_pem(data):
            try:
                certs.append(x509.load_pem_x509_certificate(block))
            except ValueError:
                continue
        if not certs:                                  # try DER (single cert)
            with contextlib.suppress(ValueError):
                certs.append(x509.load_der_x509_certificate(data))
    return certs


def _pubkey_algos(pub, kb: KnowledgeBase) -> list:
    """Map a subject public key to CryptoAlgorithm objects (sized RSA/EC are *built*,
    so they survive even when not a static KB entry, e.g. RSA-3072)."""
    def resolve(built):
        return kb.by_canonical(built.canonical) or built
    if isinstance(pub, rsa.RSAPublicKey):
        return [resolve(params.build_rsa(pub.key_size))]
    if isinstance(pub, ec.EllipticCurvePublicKey):
        ec_algo = resolve(params.build_ec((pub.curve.name or "").lower(),
                                          primitive="signature", name="EC"))
        return [a for a in (kb.by_canonical("ECDSA"), ec_algo) if a]
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return [a for a in (kb.by_canonical("Ed25519"),) if a]
    if isinstance(pub, ed448.Ed448PublicKey):
        return [a for a in (kb.by_canonical("Ed448"),) if a]
    if isinstance(pub, dsa.DSAPublicKey):
        return [a for a in (kb.by_canonical("DSA"),) if a]
    return []


def _oid_algos(oid, kb: KnowledgeBase) -> tuple[list, str]:
    """Last resort for a key/signature the installed ``cryptography`` cannot type: resolve
    the raw ``AlgorithmIdentifier`` OID. Returns (algorithms, parameter-set label)."""
    dotted = getattr(oid, "dotted_string", "") if oid is not None else ""
    hit = oids.resolve(dotted, kb)
    return ([hit[0]], hit[1]) if hit else ([], "")


def _key_functions(cert) -> list[str]:
    """What the certificate allows its key to do (Key Usage, RFC 5280 §4.2.1.3); empty when
    it does not say, so nothing is guessed. A CA key without the extension signs."""
    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        signs = (usage.digital_signature or usage.content_commitment
                 or usage.key_cert_sign or usage.crl_sign)
        return ((["encrypt", "decrypt"] if usage.key_encipherment or usage.data_encipherment
                 else []) + (["keyderive"] if usage.key_agreement else [])
                + (["sign", "verify"] if signs else []))
    except (x509.ExtensionNotFound, ValueError, x509.DuplicateExtension):
        pass
    try:
        ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except (x509.ExtensionNotFound, ValueError, x509.DuplicateExtension):
        ca = False
    return ["sign", "verify"] if ca else []


def cert_to_findings(cert, path: str, kb: KnowledgeBase) -> list[Finding]:
    """Findings for a single parsed x509.Certificate (shared with the keystore parser)."""
    try:
        # a real trust store contains certificates that bend the rules (an attribute longer
        # than RFC 4514's 64 characters, for instance). We only render the name for the
        # snippet, so keep the warning out of the scan output.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            subject = cert.subject.rfc4514_string()
    except ValueError:
        subject = ""
    try:
        not_after = cert.not_valid_after_utc
    except AttributeError:                             # cryptography < 42
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
    expired = not_after < datetime.now(timezone.utc)
    when = not_after.strftime("%Y-%m-%d")
    sig_name = getattr(cert.signature_algorithm_oid, "_name", "") or ""

    # public-key algorithm (the quantum-relevant asset this cert certifies)
    try:
        pub = cert.public_key()
    except (ValueError, UnsupportedAlgorithm):
        # a key type this build of `cryptography` cannot model
        pub = None               # (post-quantum, exotic curves) — the OID still names it
    key_algos = _pubkey_algos(pub, kb) if pub is not None else []
    if not key_algos:
        key_algos, _ = _oid_algos(getattr(cert, "public_key_algorithm_oid", None), kb)
    # signature algorithm: e.g. "sha256WithRSAEncryption" -> SHA-256 + RSA
    sig_algos = [kb.by_canonical(c) for a in kb.matches_in_name(sig_name)
                 for c in params.neutralize_ec(a)]
    if not any(a for a in sig_algos):
        # unnamed OID ("Unknown OID" for e.g. id-ml-dsa-65): resolve the OID itself
        sig_algos, sig_label = _oid_algos(cert.signature_algorithm_oid, kb)
        sig_name = sig_name if sig_name and sig_name != "Unknown OID" else sig_label
    summary = (f"{subject[:80] or 'X.509 cert'} · "
               f"{'EXPIRED ' if expired else 'valid until '}{when} · sig={sig_name}")

    algos = [a for a in key_algos + sig_algos if a is not None]
    if any(a.canonical.startswith("RSA-") for a in algos):   # drop generic RSA when sized
        algos = [a for a in algos if a.canonical != "RSA"]
    key_use = _key_functions(cert)
    key_names = {a.canonical for a in key_algos if a is not None}
    findings: list[Finding] = []
    seen: set = set()
    for algo in algos:
        if algo.canonical in seen:
            continue
        seen.add(algo.canonical)
        findings.append(Finding(
            raw=algo.canonical, asset_type=AssetType.ALGORITHM, algorithm=algo,
            location=Location(file=path, line=0, symbol=subject[:80], snippet=summary),
            evidence=summary, detector="x509-cert",
            confidence=0.95, confidence_level="literal",
            metadata={"functions": key_use} if algo.canonical in key_names and key_use else {}))

    # the certificate itself, as its own inventory entry (CycloneDX assetType=certificate).
    # It references the public-key + signature algorithms it certifies (bom-refs the CBOM
    # serializer resolves), so an expired/weak cert is a first-class asset, not just its algos.
    try:
        not_before = cert.not_valid_before_utc
    except AttributeError:
        not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)
    try:
        serial = format(cert.serial_number, "x")
    except ValueError:
        serial = ""
    key_canon = key_algos[-1].canonical if key_algos else ""     # EC: the curve, not "ECDSA"
    sig_canon = next((a.canonical for a in sig_algos if a is not None), "")
    findings.append(Finding(
        raw=subject[:80] or "X.509 certificate", asset_type=AssetType.CERTIFICATE,
        algorithm=None,
        location=Location(file=path, line=0, symbol=subject[:80], snippet=summary),
        evidence=summary, detector="x509-cert", confidence=0.95, confidence_level="literal",
        metadata={
            "subjectName": subject, "notValidBefore": not_before.isoformat(),
            "notValidAfter": not_after.isoformat(), "expired": expired,
            "serialNumber": serial, "signatureAlgorithmName": sig_name,
            "subjectPublicKeyAlgorithm": key_canon, "signatureAlgorithm": sig_canon,
        }))
    return findings


def scan_certificate(path: str, kb: KnowledgeBase, data: bytes) -> list[Finding]:
    """Return findings for every X.509 certificate in `data` (path is for provenance)."""
    if not _HAS_CRYPTOGRAPHY:
        return []
    out: list[Finding] = []
    for cert in _load_certs(data):
        out.extend(cert_to_findings(cert, path, kb))
    return out
