"""Keystore / key-file parser (crypto beyond source code).

Keys and the certs around them live in keystores: PKCS#12 (``.p12``/``.pfx``), Java JKS
(``.jks``/``.keystore``) and bare key files (``.key`` PEM/DER). This reports the **key
algorithm and size** (RSA-2048 / EC-P256 / Ed25519 …) and any embedded X.509 certificates —
**never reading private-key material**, only its public parameters.

Needs the optional ``cryptography`` extra; without it the parser is silently inert.
"""
from __future__ import annotations

import struct

from ..knowledge.base import KnowledgeBase
from ..model import AssetType, Finding, Location
from .certs import _HAS_CRYPTOGRAPHY, _pubkey_algos, cert_to_findings

if _HAS_CRYPTOGRAPHY:
    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization import (
        load_der_private_key,
        load_der_public_key,
        load_pem_private_key,
        load_pem_public_key,
        pkcs12,
    )

KEYSTORE_EXTENSIONS = {".p12", ".pfx", ".jks", ".keystore", ".key"}
# common empty/default keystore passwords to try (read public params only, never material)
_PASSWORDS = [None, b"", b"changeit", b"password"]
_JKS_MAGIC = b"\xfe\xed\xfe\xed"


def _key_findings(pub, path: str, kb: KnowledgeBase, note: str,
                  private: bool = False) -> list[Finding]:
    out: list[Finding] = []
    for algo in _pubkey_algos(pub, kb):
        out.append(Finding(
            raw=algo.canonical, asset_type=AssetType.ALGORITHM, algorithm=algo,
            location=Location(file=path, line=0, snippet=f"{algo.canonical} {note}"),
            evidence=f"{algo.canonical} {note}", detector="keystore",
            confidence=0.95, confidence_level="literal"))
    # a private key is itself related crypto material (the artefact CBOM should catalog),
    # distinct from the key *algorithm* — never reads the secret, only records its presence.
    if private:
        out.append(Finding(
            raw="private-key", asset_type=AssetType.RELATED_MATERIAL, algorithm=None,
            location=Location(file=path, line=0, snippet=note),
            evidence=f"private key material: {note}", detector="keystore",
            confidence=0.9, confidence_level="literal",
            metadata={"materialType": "private-key"}))
    return out


def _read_utf(data: bytes, off: int) -> int:
    n = struct.unpack(">H", data[off:off + 2])[0]
    return off + 2 + n


def _read_der_cert(data: bytes, off: int, certs: list) -> int:
    off = _read_utf(data, off)                          # cert type string (e.g. "X.509")
    clen = struct.unpack(">I", data[off:off + 4])[0]
    off += 4
    certs.append(data[off:off + clen])
    return off + clen


def _jks_certs(data: bytes) -> list[bytes]:
    """Extract the DER certificates from a JKS keystore (key material stays encrypted)."""
    certs: list[bytes] = []
    try:
        off = 8                                        # magic(4) + version(4)
        count = struct.unpack(">I", data[off:off + 4])[0]
        off += 4
        for _ in range(count):
            tag = struct.unpack(">I", data[off:off + 4])[0]
            off += 4
            off = _read_utf(data, off)                  # alias
            off += 8                                    # creation timestamp
            if tag == 1:                                # private-key entry
                klen = struct.unpack(">I", data[off:off + 4])[0]
                off += 4 + klen                         # skip the protected key blob
                chain = struct.unpack(">I", data[off:off + 4])[0]
                off += 4
                for _c in range(chain):
                    off = _read_der_cert(data, off, certs)
            elif tag == 2:                              # trusted-cert entry
                off = _read_der_cert(data, off, certs)
            else:
                break
    except (struct.error, IndexError):
        pass                                            # best-effort: return what we parsed
    return certs


def scan_keystore(path: str, kb: KnowledgeBase, data: bytes) -> list[Finding]:
    """Return key + embedded-certificate findings for a keystore / key file."""
    if not _HAS_CRYPTOGRAPHY:
        return []
    low = path.lower()
    out: list[Finding] = []

    # Dispatch by CONTENT first, not by extension: since Java 9 / modern keytool, a
    # `.jks`/`.keystore` file is PKCS#12 by default, so the extension alone must not force
    # JKS parsing. Genuine JKS is identified by its magic (FE ED FE ED); anything else with
    # a keystore extension is tried as PKCS#12.
    if data[:4] == _JKS_MAGIC:
        for der in _jks_certs(data):
            try:
                out += cert_to_findings(x509.load_der_x509_certificate(der), path, kb)
            except ValueError:
                continue
        return out

    if low.endswith((".p12", ".pfx", ".jks", ".keystore")):
        for pw in _PASSWORDS:
            try:
                key, cert, extra = pkcs12.load_key_and_certificates(data, pw)
            except (ValueError, TypeError, UnsupportedAlgorithm):
                continue
            if key is not None:
                out += _key_findings(key.public_key(), path, kb, "private key (PKCS#12)", private=True)
            for c in [cert, *(extra or [])]:
                if c is not None:
                    out += cert_to_findings(c, path, kb)
            break
        return out

    # bare key file (.key): public or unencrypted private key, PEM or DER
    for loader, arg in ((load_pem_public_key, False), (load_der_public_key, False),
                        (load_pem_private_key, True), (load_der_private_key, True)):
        try:
            obj = loader(data, password=None) if arg else loader(data)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            continue
        pub = obj.public_key() if arg else obj
        return _key_findings(pub, path, kb, "key file", private=arg)
    return out
