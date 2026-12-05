"""CVE providers. The NVD provider queries the public NVD 2.0 API.

Design goals:
  * dependency-free (urllib),
  * cached on disk so repeated/offline runs are reproducible,
  * fail soft: any network/parse error yields [] plus a note, never a crash.
"""
from __future__ import annotations

import contextlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import ClassVar, Protocol

from . import cvss

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_SEVERITY = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}


@dataclass
class CveInfo:
    id: str
    description: str = ""
    severity: str = "unknown"          # lowercased CycloneDX rating severity
    score: float | None = None
    vector: str = ""
    cwes: list[str] = field(default_factory=list)
    source: str = "NVD"
    aliases: list[str] = field(default_factory=list)

    @property
    def url(self) -> str:
        if self.source == "OSV":
            return f"https://osv.dev/vulnerability/{self.id}"
        return f"https://nvd.nist.gov/vuln/detail/{self.id}"


class CveProvider(Protocol):
    def find_cves(self, product: str, version: str | None,
                  ecosystem: str = "pypi") -> list[CveInfo]: ...


def _default_max_age() -> float:
    """Cache lifetime in seconds: 24 h, or ``SHORSIGHT_CVE_CACHE_HOURS`` (0 = always refetch)."""
    try:
        return float(os.environ.get("SHORSIGHT_CVE_CACHE_HOURS", "24")) * 3600
    except ValueError:
        return 24 * 3600.0


class _DiskCacheMixin:
    """Per-(product, version) JSON cache so repeated runs are fast and offline-able.

    Entries expire after `max_age` seconds: CVE databases grow daily, and a cache that
    never expired kept serving the answer from the first lookup — new advisories against
    an unchanged library version never appeared. An expired entry is still the fallback
    when the live lookup fails, so an offline run degrades to "last known" instead of none.
    """

    cache_dir: str
    max_age: float | None = None       # None -> _default_max_age()

    def _cache_path(self, product: str, version: str | None) -> str:
        safe = urllib.parse.quote(f"{product}@{version or 'any'}", safe="")
        return os.path.join(self.cache_dir, f"{safe}.json")

    def _cache_fresh(self, product: str, version: str | None) -> bool:
        age = self.max_age if self.max_age is not None else _default_max_age()
        try:
            return time.time() - os.path.getmtime(self._cache_path(product, version)) < age
        except OSError:
            return False

    def _read_cache(self, product: str, version: str | None,
                    allow_stale: bool = False) -> list[CveInfo] | None:
        path = self._cache_path(product, version)
        if not os.path.exists(path):
            return None
        if not allow_stale and not self._cache_fresh(product, version):
            return None
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            return [CveInfo(**d) for d in data]
        except (OSError, ValueError, TypeError):
            return None

    def _write_cache(self, product: str, version: str | None, cves: list[CveInfo]) -> None:
        with contextlib.suppress(OSError), \
                open(self._cache_path(product, version), "w", encoding="utf-8") as fh:
            json.dump([vars(c) for c in cves], fh)


class NullCveProvider:
    """Used when CVE lookup is disabled — keeps the engine logic uniform."""

    def find_cves(self, product: str, version: str | None,
                  ecosystem: str = "pypi") -> list[CveInfo]:
        return []


class NvdCveProvider(_DiskCacheMixin):
    def __init__(self, cache_dir: str | None = None, api_key: str | None = None,
                 max_results: int = 25, throttle: float = 6.0,
                 max_age: float | None = None):
        self.max_age = max_age
        self.cache_dir = cache_dir or os.path.join(
            os.path.expanduser("~"), ".cache", "shorsight", "nvd")
        os.makedirs(self.cache_dir, exist_ok=True)
        self.api_key = api_key or os.environ.get("NVD_API_KEY")
        self.max_results = max_results
        self.throttle = throttle          # seconds between live calls (NVD rate limit)
        self.notes: list[str] = []
        self._last_call = 0.0

    # ----- public -------------------------------------------------------
    def find_cves(self, product: str, version: str | None,
                  ecosystem: str = "pypi") -> list[CveInfo]:
        # NVD matches by CPE product and is ecosystem-agnostic; ignore `ecosystem`.
        cached = self._read_cache(product, version)
        if cached is not None:
            return cached
        try:
            raw = self._query(product, version)
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            stale = self._read_cache(product, version, allow_stale=True)
            self.notes.append(f"NVD lookup failed for {product}: {e} (offline?)"
                              + ("; using the expired cache entry" if stale is not None else ""))
            return stale or []
        cves = self._parse(raw)
        self._write_cache(product, version, cves)
        return cves

    # ----- HTTP ---------------------------------------------------------
    def _query(self, product: str, version: str | None) -> dict:
        if version:
            match = f"cpe:2.3:a:*:{product}:{version}:*:*:*:*:*:*:*"
            params = {"virtualMatchString": match, "resultsPerPage": self.max_results}
        else:
            params = {"keywordSearch": product, "resultsPerPage": self.max_results}
        url = f"{NVD_API}?{urllib.parse.urlencode(params)}"

        wait = self.throttle - (time.monotonic() - self._last_call)
        if wait > 0:
            time.sleep(wait)
        headers = {"User-Agent": "shorsight/0.1"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=20) as resp:
            self._last_call = time.monotonic()
            return json.loads(resp.read().decode("utf-8"))

    # ----- parsing ------------------------------------------------------
    @staticmethod
    def _parse(raw: dict) -> list[CveInfo]:
        out: list[CveInfo] = []
        for item in raw.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cid = cve.get("id", "")
            if not cid:
                continue
            desc = next((d["value"] for d in cve.get("descriptions", [])
                         if d.get("lang") == "en"), "")
            sev, score, vector = "unknown", None, ""
            metrics = cve.get("metrics", {})
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(key):
                    m = metrics[key][0]
                    data = m.get("cvssData", {})
                    score = data.get("baseScore")
                    vector = data.get("vectorString", "")
                    s = (m.get("baseSeverity") or data.get("baseSeverity") or "").upper()
                    sev = s.lower() if s in _SEVERITY else "unknown"
                    if score is None and vector:     # provided score missing -> compute it
                        score = cvss.base_score(vector)
                        if sev == "unknown":
                            sev = cvss.severity_for(score)
                    break
            cwes: list[str] = []
            for w in cve.get("weaknesses", []):
                for d in w.get("description", []):
                    val = d.get("value", "")
                    if val.startswith("CWE-") and val not in cwes:
                        cwes.append(val)
            out.append(CveInfo(id=cid, description=desc[:300], severity=sev,
                               score=score, vector=vector, cwes=cwes))
        return out


class OsvCveProvider(_DiskCacheMixin):
    """Query OSV.dev by ecosystem+package+version (PURL-style).

    For language packages this is more reliable than NVD CPE matching: no vendor
    guessing, no API key, no strict rate limit. CVE ids are surfaced from the
    OSV record's `aliases` when present, otherwise the native OSV id is kept.
    """

    API = "https://api.osv.dev/v1/query"
    # our ecosystem ids -> OSV ecosystem names
    _ECOSYSTEMS: ClassVar[dict[str, str]] = {
        "pypi": "PyPI", "npm": "npm", "go": "Go", "maven": "Maven",
        "cargo": "crates.io", "nuget": "NuGet", "packagist": "Packagist",
        "rubygems": "RubyGems"}

    def __init__(self, cache_dir: str | None = None, max_age: float | None = None):
        self.max_age = max_age
        self.cache_dir = cache_dir or os.path.join(
            os.path.expanduser("~"), ".cache", "shorsight", "osv")
        os.makedirs(self.cache_dir, exist_ok=True)
        self.notes: list[str] = []

    def find_cves(self, product: str, version: str | None,
                  ecosystem: str = "pypi") -> list[CveInfo]:
        osv_eco = self._ECOSYSTEMS.get(ecosystem.lower(), "PyPI")
        cache_key = f"{ecosystem}:{product}"          # keep PyPI/npm of same name apart
        cached = self._read_cache(cache_key, version)
        if cached is not None:
            return cached
        payload: dict = {"package": {"ecosystem": osv_eco, "name": product}}
        if version:
            payload["version"] = version
        try:
            req = urllib.request.Request(
                self.API, data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json",
                         "User-Agent": "shorsight/0.1"}, method="POST")
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            stale = self._read_cache(cache_key, version, allow_stale=True)
            self.notes.append(f"OSV lookup failed for {product}: {e} (offline?)"
                              + ("; using the expired cache entry" if stale is not None else ""))
            return stale or []
        cves = self._parse(raw)
        self._write_cache(cache_key, version, cves)
        return cves

    @staticmethod
    def _parse(raw: dict) -> list[CveInfo]:
        out: list[CveInfo] = []
        for v in raw.get("vulns", []):
            aliases = [a for a in v.get("aliases", []) if a.startswith("CVE-")]
            vid = aliases[0] if aliases else v.get("id", "")
            if not vid:
                continue
            desc = (v.get("summary") or v.get("details") or "")[:300]
            vector, score, sev = "", None, "unknown"
            for s in v.get("severity", []):
                if s.get("type", "").startswith("CVSS") and s.get("score"):
                    raw = str(s["score"])
                    try:
                        score = float(raw)           # OSV already gave a numeric score -> use it
                    except ValueError:
                        vector = raw                 # OSV gave a CVSS vector -> compute the score
                        score = cvss.base_score(vector)
                    break
            dbs = v.get("database_specific", {})
            if score is not None:                    # severity derived from the same source as score
                sev = cvss.severity_for(score)
            else:                                    # no CVSS at all -> fall back to stated severity
                raw_sev = str(dbs.get("severity", "")).upper()
                if raw_sev in _SEVERITY:
                    sev = raw_sev.lower()
            cwes = [c for c in dbs.get("cwe_ids", []) if str(c).startswith("CWE-")]
            out.append(CveInfo(id=vid, description=desc, severity=sev, score=score,
                               vector=vector, cwes=cwes, source="OSV",
                               aliases=v.get("aliases", [])))
        return out
