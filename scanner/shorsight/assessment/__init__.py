"""Assessment layer (M4): map detected crypto to CWE weaknesses and CVE records.

CWE resolution is offline and deterministic (curated catalog) so the security
rationale is reproducible. CVE lookup is opt-in and online (NVD), with on-disk
caching and a graceful offline fallback.
"""
from .engine import Assessment, assess

__all__ = ["Assessment", "assess"]
