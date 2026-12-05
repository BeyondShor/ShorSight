"""shorsight — extract a cryptography inventory (CBOM) from a system.

The scanner is intentionally split into independent layers so each can be
extended (more languages, more sources, more libraries) without touching
the others:

    sources      -> acquire input (local path, git URL, container image)
    images       -> export and flatten a container image into a directory
    detectors    -> language-specific detection producing `Finding`s
    network      -> captured traffic (pcap) and live SSH/TLS endpoints
    assessment   -> declared and installed package versions, CVE/CWE enrichment
    knowledge    -> the knowledge base (library catalog + algorithm normalization)
    cbom         -> serialize findings into a CycloneDX 1.7 CBOM
    governance   -> compliance, quantum risk and crypto-agility maturity
"""

__version__ = "0.3.0"
