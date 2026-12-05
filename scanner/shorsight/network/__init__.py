"""Network crypto analysis.

Two complementary axes beyond source code:
  * **pcap** (M5) — passive: transport crypto extracted from a captured flow.
  * **endpoint** — active: the crypto a live SSH/TLS service actually offers,
    discovered via nmap and enumerated with ssh-audit/testssl.sh (or a built-in probe).
"""
from .endpoint import EndpointScan, scan_endpoints, to_scan_result
from .pcap import scan_pcap

__all__ = ["EndpointScan", "scan_endpoints", "scan_pcap", "to_scan_result"]
