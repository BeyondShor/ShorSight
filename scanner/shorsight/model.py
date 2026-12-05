"""Internal data model shared by all detectors and the CBOM serializer.

This model is deliberately decoupled from the CycloneDX schema: detectors only
ever produce `Finding`s, and the `cbom` layer is the single place that knows how
to translate them into CycloneDX. That keeps the detection logic stable even if
the output format changes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

# Every provenance kind a finding's `Location.source_kind` (and a `ScanResult.sources`
# entry) can carry. This is the canonical registry: the web UI renders an icon per kind and
# `tests/test_webui.py` fails if one is missing, so the UI cannot silently lag the scanner.
SOURCE_KINDS = (
    "local",            # a directory or file on disk
    "repository",       # a cloned git repository
    "image",            # a container image (flattened layers)
    "network",          # a packet capture
    "endpoint",         # an actively scanned live SSH/TLS endpoint
    "certificate",      # an X.509 certificate file
    "keystore",         # a keystore / key file
    "config",           # a TLS/SSH configuration file
    "manual",           # hand-declared assets
    "imported",         # assets imported from a foreign CBOM
)


class AssetType(str, Enum):
    """Maps onto CycloneDX `cryptoProperties.assetType`."""

    ALGORITHM = "algorithm"
    PROTOCOL = "protocol"
    CERTIFICATE = "certificate"
    RELATED_MATERIAL = "related-crypto-material"
    LIBRARY = "library"


class ClassicalStatus(str, Enum):
    """Security against classical (non-quantum) adversaries."""

    SECURE = "secure"
    WEAK = "weak"
    BROKEN = "broken"
    UNKNOWN = "unknown"


class QuantumStatus(str, Enum):
    """Resistance against a cryptographically relevant quantum computer."""

    SAFE = "safe"          # not threatened by Shor/Grover in a practical way
    UNSAFE = "unsafe"      # broken by Shor (RSA/ECC/DH) — must be migrated
    UNKNOWN = "unknown"


@dataclass
class Location:
    """Where in the scanned target a finding occurred."""

    file: str
    line: int
    end_line: int | None = None
    symbol: str = ""        # the resolved dotted symbol, e.g. "hashlib.md5"
    snippet: str = ""
    source: str = ""        # provenance label: repo name / dir / pcap file
    source_kind: str = ""   # "repo" | "local" | "network"


@dataclass
class CryptoAlgorithm:
    """A normalized cryptographic algorithm with its assessment metadata.

    Populated from the knowledge base. `canonical` is the single normalized
    spelling that de-duplicates variants like ``AES-256-GCM`` / ``aes256gcm``.
    """

    canonical: str
    name: str                                   # algorithm family name, e.g. "AES"
    primitive: str = "unknown"                  # CycloneDX primitive: ae, hash, signature, ...
    parameter_set: str | None = None         # e.g. "256"
    mode: str | None = None                   # e.g. "gcm"
    family: str = "unknown"                      # symmetric-block, asymmetric, hash, kdf, pqc, ...
    classical: ClassicalStatus = ClassicalStatus.UNKNOWN
    quantum: QuantumStatus = QuantumStatus.UNKNOWN
    rationale: str = ""
    cwe: list[str] = field(default_factory=list)
    nist_quantum_level: int | None = None
    oid: str | None = None
    # PQ/T hybrids (X25519MLKEM768 ...): the classical and post-quantum parts it combines
    components: list[str] = field(default_factory=list)


@dataclass
class Finding:
    """A single detected piece of evidence about cryptography usage."""

    raw: str                                     # the raw token/string detected
    asset_type: AssetType
    location: Location
    evidence: str                                # human-readable: "call hashlib.md5(...)"
    algorithm: CryptoAlgorithm | None = None  # None when unidentified
    library: str | None = None                # owning library, e.g. "cryptography"
    is_sink: bool = False                        # associated with network / external I/O
    detector: str = ""                           # which detector produced this
    confidence: float = 1.0
    # evidence grade for `crypto:confidence` (see cbom.builder):
    #   "resolved"  : import/symbol was resolved (semantic detectors, default)
    #   "name-only" : bare string/identifier match (generic detector) — least certain
    #   ("literal" is derived in the builder when a size/mode literal was read)
    confidence_level: str = "resolved"
    notes: str = ""
    # structured extras the CBOM serializer renders into type-specific CycloneDX
    # fields: certificate metadata (subject/validity/refs), related-crypto-material
    # `type`, protocol cipherSuites/version. Free-form so detectors stay decoupled.
    metadata: dict = field(default_factory=dict)
