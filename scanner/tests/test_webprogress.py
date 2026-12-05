"""Scan progress in the web app: the recorded state, and the endpoint that serves it.

The browser cannot be handed a terminal bar, so the scan records its state under a job id
and the page polls for it on a second connection. These tests cover both halves — what
`WebProgress` reports, and that `/api/scan` keeps answering exactly as before with or
without a job."""
import json
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
from shorsight.inventory.server import _JOBS, MAX_JOBS, _Handler, _job
from shorsight.progress import WebProgress


# --------------------------------------------------------------------------- #
# WebProgress: what a poll sees
# --------------------------------------------------------------------------- #
def test_snapshot_reports_a_determinate_phase():
    p = WebProgress()
    p.target("service")
    p.start("files", 200)
    p.advance(50)
    s = p.snapshot()
    assert s["label"] == "service"
    assert (s["current"], s["total"], s["percent"]) == (50, 200, 25.0)
    assert s["stage"] == "reading 200 files"
    assert s["done"] is False


def test_an_indeterminate_stage_reports_no_bar():
    """Cloning has nothing to measure — it must report no percentage rather than a fake one."""
    p = WebProgress()
    p.stage("cloning repository…")
    s = p.snapshot()
    assert s["stage"] == "cloning repository…"
    assert s["total"] == 0 and s["percent"] is None


def test_a_stage_after_a_count_clears_the_count():
    """Regression: the counter used to survive into the next indeterminate stage, so the
    snapshot reported a leftover count against a zero total ('1050/0')."""
    p = WebProgress()
    p.start("files", 1050)
    p.advance(1050)
    p.stage("reading dependency manifests…")
    s = p.snapshot()
    assert (s["current"], s["total"]) == (0, 0)
    assert s["percent"] is None


def test_snapshot_clamps_an_overcount():
    p = WebProgress()
    p.start("files", 10)
    p.advance(99)
    s = p.snapshot()
    assert s["current"] == 10 and s["percent"] == 100.0


def test_finish_marks_it_done():
    p = WebProgress()
    p.start("files", 4)
    assert p.snapshot()["done"] is False
    p.finish()
    assert p.snapshot()["done"] is True


def test_snapshot_is_json_serialisable():
    p = WebProgress()
    p.target("x")
    p.start("files", 3)
    p.advance()
    json.dumps(p.snapshot())      # would raise if a value were not serialisable


def test_concurrent_advances_are_not_lost():
    """The scan thread writes while the polling thread reads — the count must be exact."""
    p = WebProgress()
    p.start("files", 4000)
    threads = [threading.Thread(target=lambda: [p.advance() for _ in range(1000)])
               for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert p.snapshot()["current"] == 4000


# --------------------------------------------------------------------------- #
# the job registry
# --------------------------------------------------------------------------- #
def test_job_registers_and_cleans_up():
    with _job("abc123") as reporter:
        assert isinstance(reporter, WebProgress)
        assert _JOBS.get("abc123") is reporter
    assert "abc123" not in _JOBS, "the job outlived its scan"


def test_job_cleans_up_even_when_the_scan_raises():
    with pytest.raises(ValueError), _job("boom1"):
        raise ValueError("scan failed")
    assert "boom1" not in _JOBS


@pytest.mark.parametrize("bad", ["", "has space", "a/b", "x" * 65, "drop;table", "../etc"])
def test_a_malformed_job_id_yields_no_reporter(bad):
    """A client may send anything; an id that isn't plain and short simply gets no
    progress rather than becoming a dictionary key."""
    with _job(bad) as reporter:
        assert reporter is None
    assert bad not in _JOBS


def test_the_registry_is_bounded():
    """A client that starts scans and never finishes them must not grow the registry."""
    kept = [_job(f"job{i}") for i in range(MAX_JOBS + 10)]
    for cm in kept:
        cm.__enter__()
    try:
        assert len(_JOBS) <= MAX_JOBS
    finally:
        for cm in kept:
            cm.__exit__(None, None, None)


# --------------------------------------------------------------------------- #
# the endpoint
# --------------------------------------------------------------------------- #
@pytest.fixture(autouse=True)
def clean_registry():
    """`_JOBS` is a module global. Clear it around every test so one test's leftovers can
    never decide another's outcome."""
    _JOBS.clear()
    yield
    _JOBS.clear()


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def _get(base, path, timeout=60):
    with urllib.request.urlopen(base + path, timeout=timeout) as r:
        return json.loads(r.read())


@pytest.fixture
def project(tmp_path):
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (tmp_path / "sshd_config").write_text("Ciphers 3des-cbc\n")
    return tmp_path


def test_unknown_job_is_answered_not_errored(server):
    """A poll that arrives before the scan registers (or after it finished) is normal."""
    assert _get(server, "/api/scan-progress?job=nosuchjob") == {"unknown": True}
    assert _get(server, "/api/scan-progress") == {"unknown": True}


def test_scan_still_works_without_a_job(server, project):
    """Backwards compatibility: the endpoint answered CBOMs before progress existed."""
    cbom = _get(server, f"/api/scan?target={project}&assess=0")
    assert cbom["bomFormat"] == "CycloneDX"
    assert any("MD5" in (c.get("name") or "") for c in cbom["components"])


def test_scan_with_a_job_returns_the_same_cbom(server, project):
    """Progress is a side channel — it must not alter the response."""
    plain = _get(server, f"/api/scan?target={project}&assess=0")
    withjob = _get(server, f"/api/scan?target={project}&assess=0&job=jobA1")
    assert sorted(c["name"] for c in plain["components"]) == \
        sorted(c["name"] for c in withjob["components"])
    assert len(plain["components"]) == len(withjob["components"])
    assert "jobA1" not in _JOBS      # cleaned up after the response


def test_progress_is_visible_while_a_scan_runs(server, tmp_path):
    """The real thing: poll from one thread while another scans, and see live state."""
    src = tmp_path / "many"
    src.mkdir()
    for i in range(400):
        (src / f"m{i}.py").write_text("import hashlib\nhashlib.sha256(b'x')\n")

    seen, done = [], threading.Event()

    def poll():
        # pace it like the page does; an unpaced loop opens thousands of connections a
        # second, and that socket churn is enough to break an unrelated later request
        while not done.is_set():
            try:
                s = _get(server, "/api/scan-progress?job=liveJob", timeout=10)
                if not s.get("unknown"):
                    seen.append(s)
            except (urllib.error.URLError, OSError):
                pass
            time.sleep(0.01)

    t = threading.Thread(target=poll, daemon=True)
    t.start()
    try:
        cbom = _get(server, f"/api/scan?target={src}&assess=0&job=liveJob")
    finally:
        done.set()
        t.join(timeout=5)

    assert cbom["bomFormat"] == "CycloneDX"
    assert seen, "no live progress was observed during the scan"
    counted = [s for s in seen if s["total"] > 0]
    assert counted, "the scan never reported a determinate phase"
    assert counted[-1]["total"] == 400, "the denominator is not the real file count"
    assert max(s["current"] for s in counted) > 0
    # every frame must be internally consistent
    for s in seen:
        assert s["current"] <= (s["total"] or s["current"])
        assert s["percent"] is None or 0 <= s["percent"] <= 100


# --------------------------------------------------------------------------- #
# the strip in the shipped page
# --------------------------------------------------------------------------- #
_HERE = Path(__file__).parent
_INDEX = _HERE.parent / "shorsight" / "inventory" / "static" / "index.html"


def test_the_page_carries_the_progress_strip():
    """Cheap guard: the markup the JS drives must actually be in the shipped file."""
    html = _INDEX.read_text(encoding="utf-8")
    for el in ('id="scanprog"', 'id="spWhat"', 'id="spStage"', 'id="spCount"', 'id="spFill"'):
        assert el in html, f"{el} missing from the shipped UI"
    assert "/api/scan-progress" in html, "the page never polls for progress"


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_progress_strip_behaviour_under_node():
    """Run the UI's own progress helpers, as shipped, against a recording DOM stub."""
    proc = subprocess.run(["node", str(_HERE / "webui" / "progress.js"), str(_INDEX)],
                          capture_output=True, check=False, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr


# --------------------------------------------------------------------------- #
# /api/enrich — the browser's CBOM export must match the console's
# --------------------------------------------------------------------------- #
def _post(base, path, payload, timeout=60):
    req = urllib.request.Request(base + path, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"},
                                 method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def test_enrich_endpoint_matches_the_cli(server, project):
    """The page exports through this endpoint precisely so it cannot drift from
    `shorsight enrich` — the same stamping code must serve both."""
    from shorsight.governance import GovernanceConfig, enrich_cbom

    cbom = _get(server, f"/api/scan?target={project}&assess=0")
    config = {"assets": {"": {}}, "risk": {"crqcYear": 2033}}
    # name the real source so its governance is carried
    label = json.loads(next(p["value"] for p in cbom["metadata"]["properties"]
                        if p["name"] == "crypto:source"))["label"] \
        if False else project.name
    config["assets"] = {label: {"owner": "Platform", "riskOwner": "Jane",
                                "criticality": "high", "shelfLifeYears": 11}}

    from_web = _post(server, "/api/enrich", {"cbom": cbom, "config": config})
    from_cli = enrich_cbom(cbom, GovernanceConfig.from_dict(config))
    assert from_web == from_cli


def test_enrich_endpoint_rejects_a_malformed_body(server):
    req = urllib.request.Request(server + "/api/enrich", data=b"{not json",
                                 headers={"Content-Type": "application/json"},
                                 method="POST")
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(req, timeout=30)
    assert e.value.code == 400


def test_enrich_with_no_governance_records_only_the_parameters_in_force(server, project):
    """With nothing filled in there is no manual record to stamp — but the Mosca
    parameters the analysis used are still in force, so the document states them."""
    cbom = _get(server, f"/api/scan?target={project}&assess=0")
    out = _post(server, "/api/enrich", {"cbom": cbom, "config": {}})
    added = [p for p in out["metadata"]["properties"]
             if p not in cbom["metadata"]["properties"]]
    assert [p["name"] for p in added] == ["crypto:riskParameters"]
    assert out["components"] == cbom["components"]


def test_absorb_endpoint_returns_what_the_document_carries(server, project):
    """The page calls this on load so its editors show the values the analysis uses."""
    cbom = _get(server, f"/api/scan?target={project}&assess=0")
    config = {"assets": {project.name: {"owner": "Platform", "riskOwner": "Jane",
                                        "criticality": "high", "shelfLifeYears": 11}},
              "camm": {"1.1": {"status": "met"}}}
    enriched = _post(server, "/api/enrich", {"cbom": cbom, "config": config})

    overlay = _post(server, "/api/absorb", {"cbom": enriched})
    assert overlay["assets"][project.name]["owner"] == "Platform"
    assert overlay["assets"][project.name]["shelfLifeYears"] == 11
    assert overlay["camm"]["1.1"]["status"] == "met"

    # a raw CBOM carries nothing
    assert _post(server, "/api/absorb", {"cbom": cbom}) == {}


def test_governing_an_enriched_cbom_needs_no_config(server, project):
    """Exactly the reported flow: load the enriched document, no governance.json."""
    cbom = _get(server, f"/api/scan?target={project}&assess=0")
    config = {"assets": {project.name: {"criticality": "high", "economicDamage": 4,
                                        "securityObjectives": {"confidentiality": 4,
                                                               "integrity": 4,
                                                               "authenticity": 4,
                                                               "nonRepudiation": 4}}}}
    enriched = _post(server, "/api/enrich", {"cbom": cbom, "config": config})

    def impacts(document, cfg):
        r = _post(server, "/api/govern", {"cbom": document, "config": cfg})
        return sorted({t["impactLevel"]
                       for b in ("acute", "quantum")
                       for cell in r["risk"]["riskMatrix"][b]["cells"]
                       for t in cell["tuples"]}), \
            {t["impactState"]
             for b in ("acute", "quantum")
             for cell in r["risk"]["riskMatrix"][b]["cells"] for t in cell["tuples"]}

    assert impacts(enriched, {}) == impacts(cbom, config)
    assert impacts(cbom, {}) != impacts(cbom, config)      # control
