"""A minimal local web server for the Crypto Inventory (stdlib only).

Serves the inventory UI and exposes `/api/scan` so a target (path or git URL)
can be scanned straight from the browser. Bound to localhost by default — it
runs the scanner (incl. `git clone`) on whatever target it is given, so it is a
local developer tool, not something to expose on a network.
"""
from __future__ import annotations

import json
import re
import threading
from contextlib import contextmanager, suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from urllib.parse import parse_qs, urlparse

from ..progress import WebProgress

_SERVE_FLAG = "<script>window.__SERVE__=true;</script>\n"
_MARKER = '<script id="cbom-data" type="application/json">null</script>'

# --- scan progress ---------------------------------------------------------------
# A scan runs inside its request; the browser polls /api/scan-progress on a second
# connection (ThreadingHTTPServer serves them concurrently) to draw the bar. Keeping the
# progress on a side channel means /api/scan still answers with exactly the CBOM it
# always did — no change to the response contract.
_JOBS: dict[str, WebProgress] = {}
_JOBS_LOCK = threading.Lock()
_JOB_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")   # client-supplied: bound it
MAX_JOBS = 32                                     # a stuck client must not grow this forever


@contextmanager
def _job(job_id: str):
    """Register a progress reporter under `job_id` for the duration of a scan.

    Yields ``None`` for a missing or malformed id, so a client that doesn't want progress
    (or sends junk) simply gets the old, silent behaviour."""
    if not job_id or not _JOB_ID.match(job_id):
        yield None
        return
    reporter = WebProgress()
    with _JOBS_LOCK:
        if len(_JOBS) >= MAX_JOBS:      # drop the oldest rather than refuse the scan
            _JOBS.pop(next(iter(_JOBS)), None)
        _JOBS[job_id] = reporter
    try:
        yield reporter
    finally:
        reporter.finish()               # let a poll in flight see 'done' before it vanishes
        with _JOBS_LOCK:
            _JOBS.pop(job_id, None)


def _page() -> str:
    tpl = (resources.files("shorsight.inventory")
           .joinpath("static/index.html").read_text("utf-8"))
    return tpl.replace(_MARKER, _SERVE_FLAG + _MARKER)


def _config_from(payload):
    """Governance config from a request, defaulting to the BSI TR-02102 template."""
    from ..governance import GovernanceConfig, default_config
    cfg = (payload or {}).get("config")
    return GovernanceConfig.from_dict(cfg) if cfg else default_config("tr-02102")


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # keep the console quiet

    def _send(self, code: int, body, ctype="application/json"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            # the browser closed the connection early (navigated away / cancelled a scan).
            # Nothing to send to — swallow it so the console stays clean and the error
            # handler doesn't try (and fail) to write a second response.
            self.close_connection = True

    def _cross_origin(self) -> bool:
        # a browser sends Origin on cross-site requests; only same-origin (localhost) may act
        origin = self.headers.get("Origin")
        return bool(origin) and urlparse(origin).hostname not in ("127.0.0.1", "localhost", "::1")

    def _body(self) -> bytes:
        length = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(length) if length else b""

    def _build_cbom(self, result, assess_on, source, reporter=None) -> dict:
        """Assess and serialise a scan result. Split from sending so a caller can finish
        the whole job *before* the client is answered — otherwise the progress entry would
        still be registered at the moment the response lands."""
        from .. import __version__
        from ..assessment import assess
        from ..cbom import build_cbom
        # The UI always asks for CVEs, and an online OSV round-trip takes seconds — say so,
        # or the bar would sit frozen at the end of the file count with nothing explaining it.
        if reporter:
            reporter.stage(f"looking up CVEs ({source.upper()})…" if assess_on
                           else "building the CBOM…")
        assessment = assess(result, online=assess_on, source=source)
        if reporter:
            reporter.stage("building the CBOM…")
        return build_cbom(result.findings, result.target_name, tool_version=__version__,
                          assessment=assessment, sources=result.sources)

    def _cbom_response(self, result, assess_on, source, reporter=None):
        self._send(200, json.dumps(self._build_cbom(result, assess_on, source, reporter)))

    def do_GET(self):
        u = urlparse(self.path)
        if u.path in ("/", "/index.html"):
            self._send(200, _page(), "text/html; charset=utf-8")
        elif u.path == "/api/scan":
            self._scan(parse_qs(u.query))
        elif u.path == "/api/scan-progress":
            self._scan_progress(parse_qs(u.query))
        elif u.path == "/api/config-template":
            from ..governance import default_config
            std = (parse_qs(u.query).get("standard") or ["tr-02102"])[0]
            self._send(200, json.dumps(default_config(
                "blank" if std == "blank" else "tr-02102").to_dict()))
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        u = urlparse(self.path)
        if self._cross_origin():
            self._send(403, json.dumps({"error": "cross-origin requests are not allowed"}))
            return
        if u.path == "/api/scan-upload":
            self._scan_upload(parse_qs(u.query))
        elif u.path == "/api/netscan":
            self._netscan(parse_qs(u.query))
        elif u.path == "/api/export":
            self._export()
        elif u.path == "/api/govern":
            self._govern()
        elif u.path == "/api/enrich":
            self._enrich()
        elif u.path == "/api/absorb":
            self._absorb()
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def _govern(self):
        """Compute compliance + risk + CAMM for a CBOM and config."""
        from ..governance import run
        try:
            payload = json.loads(self._body().decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            self._send(400, json.dumps({"error": f"invalid request: {e}"}))
            return
        cbom = payload.get("cbom") or {}
        cfg = _config_from(payload)
        try:
            self._send(200, json.dumps(run(cbom, cfg).to_dict()))
        except Exception as e:  # noqa: BLE001 — report any failure to the client as JSON
            self._send(400, json.dumps({"error": str(e)}))

    def _enrich(self):
        """Stamp the governance overlay into a CBOM, for the UI's CBOM export.

        The exported document must carry the same manual record `shorsight enrich` writes,
        so the browser and the console produce the same file. The stamping itself stays in
        `governance/enrich.py` — reimplementing it in the page's JavaScript would be a
        second source of truth that could silently drift."""
        from ..governance import enrich_cbom
        try:
            payload = json.loads(self._body().decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            self._send(400, json.dumps({"error": f"invalid request: {e}"}))
            return
        cbom = payload.get("cbom") or {}
        try:
            self._send(200, json.dumps(enrich_cbom(cbom, _config_from(payload))))
        except Exception as e:  # noqa: BLE001 — report any failure to the client as JSON
            self._send(400, json.dumps({"error": str(e)}))

    def _absorb(self):
        """The governance an enriched CBOM carries, as a governance.json fragment.

        The page calls this when a document is loaded so its editors show the same values
        the evaluation uses. Without it the tabs would compute from the stamped record
        while every input field sat empty."""
        from ..governance import overlay_from_cbom
        try:
            payload = json.loads(self._body().decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            self._send(400, json.dumps({"error": f"invalid request: {e}"}))
            return
        try:
            self._send(200, json.dumps(overlay_from_cbom(payload.get("cbom") or {})))
        except Exception as e:  # noqa: BLE001 — report any failure to the client as JSON
            self._send(400, json.dumps({"error": str(e)}))

    def _scan_progress(self, q: dict):
        """Where a running scan currently is. Polled by the browser while it waits.

        An unknown id is not an error: the scan may not have registered yet, or may
        already have finished and been cleaned up — the client just keeps its last state."""
        with _JOBS_LOCK:
            reporter = _JOBS.get((q.get("job") or [""])[0])
        self._send(200, json.dumps(reporter.snapshot() if reporter else {"unknown": True}))

    def _scan(self, q: dict):
        if self._cross_origin():
            self._send(403, json.dumps({"error": "cross-origin requests are not allowed"}))
            return
        from ..scanner import scan_target
        target = (q.get("target") or [""])[0].strip()
        if not target:
            self._send(400, json.dumps({"error": "missing target"}))
            return
        langs = q.get("language")
        try:
            with _job((q.get("job") or [""])[0]) as reporter:
                result = scan_target(target, languages=set(langs) if langs else None,
                                     progress=reporter)
                cbom = self._build_cbom(result, (q.get("assess") or ["0"])[0] == "1",
                                        (q.get("source") or ["osv"])[0], reporter)
            self._send(200, json.dumps(cbom))     # the job is deregistered by now
        except Exception as e:  # noqa: BLE001 — report any failure to the client as JSON
            self._send(400, json.dumps({"error": str(e)}))

    def _scan_upload(self, q: dict):
        """Receive an uploaded file (e.g. a pcap) and scan it server-side."""
        import os
        import shutil
        import tempfile

        from ..scanner import scan_target
        data = self._body()
        if not data:
            self._send(400, json.dumps({"error": "empty upload"}))
            return
        name = os.path.basename((q.get("name") or ["upload.bin"])[0]) or "upload.bin"
        tmp = tempfile.mkdtemp(prefix="shorsight-up-")
        path = os.path.join(tmp, name)
        try:
            with open(path, "wb") as fh:
                fh.write(data)
            with _job((q.get("job") or [""])[0]) as reporter:
                result = scan_target(path, languages=None, progress=reporter)
                cbom = self._build_cbom(result, (q.get("assess") or ["0"])[0] == "1",
                                        (q.get("source") or ["osv"])[0], reporter)
            self._send(200, json.dumps(cbom))     # the job is deregistered by now
        except Exception as e:  # noqa: BLE001 — report any failure to the client as JSON
            self._send(400, json.dumps({"error": str(e)}))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def _netscan(self, q: dict):
        """Actively scan SSH/TLS endpoints. Gated behind an explicit authorization
        acknowledgement (`ack=1`) — the UI only sends it after the user ticks the
        'I am authorized' box in the warning modal."""
        from ..network import scan_endpoints, to_scan_result
        from ..network.discovery import MAX_ADDRESSES, parse_target
        if (q.get("ack") or ["0"])[0] != "1":
            self._send(403, json.dumps({"error": "authorization acknowledgement required"}))
            return
        target = (q.get("target") or [""])[0].strip()
        if not target:
            self._send(400, json.dumps({"error": "missing target"}))
            return
        spec = parse_target(target)
        if spec.error:
            self._send(400, json.dumps({"error": spec.error}))
            return
        if spec.address_count > MAX_ADDRESSES:
            self._send(400, json.dumps({"error": f"target too large ({spec.address_count} "
                                        "addresses); narrow the range (≤ /16)"}))
            return
        try:
            scan = scan_endpoints([target])
            self._cbom_response(to_scan_result(scan, "netscan"),
                                (q.get("assess") or ["0"])[0] == "1",
                                (q.get("source") or ["osv"])[0])
        except Exception as e:  # noqa: BLE001 — report any failure to the client as JSON
            self._send(400, json.dumps({"error": str(e)}))

    def _export(self):
        """Build a multi-sheet .xlsx workbook (CBOM + computed governance) from a post."""
        from ..governance import run
        from .workbook import build_workbook
        try:
            payload = json.loads(self._body().decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            self._send(400, json.dumps({"error": f"invalid request: {e}"}))
            return
        cbom = payload["cbom"] if isinstance(payload, dict) and "cbom" in payload else payload
        cfg = _config_from(payload if isinstance(payload, dict) else {})
        gov = run(cbom, cfg).to_dict() if cbom.get("components") is not None else None
        self._send(200, build_workbook(cbom, gov),
                   "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


def _open_browser_quiet(url: str) -> None:
    """Open the browser with its stdout/stderr detached from our console.

    A Chromium-based browser writes its own noise (safe-browsing regex, GPU/capture
    warnings) to whatever fds it inherits. We point fds 1/2 at /dev/null just for the
    spawn, so the launched browser inherits those, then restore our own — keeping the
    ShorSight console clean.
    """
    import os
    import webbrowser
    devnull = os.open(os.devnull, os.O_RDWR)
    saved = os.dup(1), os.dup(2)
    try:
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
        webbrowser.open(url)
    except (webbrowser.Error, OSError):
        pass
    finally:
        os.dup2(saved[0], 1)
        os.dup2(saved[1], 2)
        for fd in (*saved, devnull):
            os.close(fd)


def serve(host: str = "127.0.0.1", port: int = 8000, open_browser: bool = True) -> None:
    httpd = ThreadingHTTPServer((host, port), _Handler)
    url = f"http://{host}:{port}/"
    print(f"ShorSight running at {url}  (Ctrl-C to stop)", flush=True)
    if open_browser:
        import threading
        with suppress(RuntimeError):          # can't start new thread
            threading.Timer(0.6, lambda: _open_browser_quiet(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped", flush=True)
    finally:
        httpd.server_close()
