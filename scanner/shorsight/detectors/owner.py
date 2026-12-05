"""Which crypto library an algorithm finding belongs to.

The owning library is not cosmetic metadata: it is the join key for two things the
inventory depends on.

  * the **vulnerability match** — `governance/inventory.py` maps a CVE to an algorithm
    through the library that provides it, and `governance/risk.py` escalates a tuple into
    the *acute* regime on a critical/high library CVE. An algorithm with no library can
    never be flagged that way.
  * the **dependency graph** — the `lib/x provides crypto/y` edge in the CBOM
    (`cbom/builder.py`) is built from exactly this attribution.

Attribution follows the tool's honesty rule (A7). A detector registers every crypto module
it resolves while deciding the file is relevant; an algorithm found afterwards is then
attributed:

  1. to the module the detector resolved it *through*, when it knows one (a Rust ``use``
     crate, a libsodium ``crypto_*`` prefix, a BouncyCastle type) — passed as ``hint``;
  2. otherwise to the single crypto library the file uses, when there is exactly one;
  3. otherwise not at all. A file pulling in both OpenSSL and libsodium gives no basis to
     say which one a bare ``SHA256`` identifier came from, and a wrong attribution would
     hang another library's CVEs onto the algorithm — worse than leaving it open.
"""
from __future__ import annotations


class LibraryOwner:
    """Collects the crypto libraries a file uses and attributes findings to them."""

    __slots__ = ("_libs",)

    def __init__(self) -> None:
        self._libs: list[str] = []

    def add(self, library: str | None) -> str | None:
        """Register a crypto library the file resolved (import / include / use)."""
        if library and library not in self._libs:
            self._libs.append(library)
        return library

    @property
    def libraries(self) -> list[str]:
        return list(self._libs)

    @property
    def sole(self) -> str | None:
        """The library, when the file uses exactly one; otherwise None."""
        return self._libs[0] if len(self._libs) == 1 else None

    def resolve(self, hint: str | None = None) -> str | None:
        """The owning library for a finding: an explicit `hint` wins, else the sole one."""
        return hint or self.sole
