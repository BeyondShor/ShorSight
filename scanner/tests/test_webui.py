"""Run the web UI's behavioural test suite (webui/suite.js) under node.

The UI is a single hand-written HTML file with ~1500 lines of vanilla JS, and it renders
*imported* CBOMs — a supplier's, another tool's, a hand-edited one (A3/A4). Every value it
displays is therefore untrusted input, which the Python test suite cannot exercise at all.

This test splices the app's <script> blocks straight out of the shipped
``inventory/static/index.html`` (so the file under test is the one that ships), joins them
with a DOM stub that records innerHTML assignments, and runs ``webui/suite.js`` over it.
Skipped when node is unavailable.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

_HERE = Path(__file__).parent
_WEBUI = _HERE / "webui"
_INDEX = _HERE.parent / "shorsight" / "inventory" / "static" / "index.html"
_SCRIPT = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.DOTALL)

_EXPORTS = """
module.exports = {SINK, parseCBOM, mergeCBOM, mergeDeps, esc, linkify, countBy, propMap, blobUrl,
  renderAlgos, renderCompliance, renderRisk, renderMaturity,
  get MODEL(){return MODEL;},         set MODEL(v){MODEL=v;},
  get RAW_CBOM(){return RAW_CBOM;},   set RAW_CBOM(v){RAW_CBOM=v;},
  get GOVRESULT(){return GOVRESULT;}, set GOVRESULT(v){GOVRESULT=v;},
  get GOV(){return GOV;},             set GOV(v){GOV=v;}};
"""


def _app_source() -> str:
    """The UI's own JavaScript, as shipped: every script block over 50 lines."""
    blocks = [b for b in _SCRIPT.findall(_INDEX.read_text(encoding="utf-8"))
              if len(b.splitlines()) > 50]
    assert blocks, "no application script block found in index.html"
    return "require('./stub.js');\n" + "\n".join(blocks) + _EXPORTS


def test_index_html_has_the_expected_script_blocks():
    """Guards the extraction above: if the UI is restructured, this test says so rather
    than the suite silently testing nothing."""
    blocks = [b for b in _SCRIPT.findall(_INDEX.read_text(encoding="utf-8"))
              if len(b.splitlines()) > 50]
    assert len(blocks) == 2, f"expected 2 application script blocks, found {len(blocks)}"


def test_every_source_kind_has_an_icon():
    """The UI must not lag the scanner.

    `model.SOURCE_KINDS` is the canonical registry of provenance kinds a CBOM can carry; the
    inventory renders one icon per kind. Adding a source to the scanner without teaching the
    UI about it would silently show a bullet placeholder instead of the source — so this test
    fails until the icon map is updated too."""
    from shorsight.model import SOURCE_KINDS
    html = _INDEX.read_text(encoding="utf-8")
    m = re.search(r"const SRC_ICON=\{(.*?)\};", html, re.DOTALL)
    assert m, "SRC_ICON map not found in index.html"
    icons = set(re.findall(r"([A-Za-z_][\w-]*)\s*:", m.group(1)))
    missing = sorted(set(SOURCE_KINDS) - icons)
    assert not missing, f"the UI has no provenance icon for: {', '.join(missing)}"


def test_untrusted_values_cannot_break_the_layout():
    """Everything the UI displays comes from a scanned system, and some of it is one long
    unbreakable token — an X.509 subject like
    ``1.2.840.113549.1.9.1=info@e-szigno.hu,CN=Microsec e-Szigno Root CA 2009,O=…`` has no
    spaces, and browsers do not break at ``=`` or ``,``. Such a value sets the minimum width
    of its container: a table column, the detail drawer, a source pill. Without an explicit
    wrapping rule the element pushes the page sideways, which is exactly what a CA bundle in a
    container image (hundreds of long subjects) triggers.

    These selectors are therefore load-bearing, not cosmetic."""
    style = re.search(r"<style>(.*?)</style>", _INDEX.read_text(encoding="utf-8"), re.DOTALL)
    assert style, "no stylesheet found in index.html"
    css = re.sub(r"/\*.*?\*/", "", style.group(1), flags=re.DOTALL)      # ignore comments

    def rule(selector: str) -> str:
        m = re.search(rf"(?:^|\}}|;)\s*{re.escape(selector)}\s*\{{([^}}]*)\}}", css, re.DOTALL)
        assert m, f"no CSS rule for {selector}"
        return m.group(1)

    for selector in ("th,td", ".pill", ".occ", "#detail h2", "#detail .kv>*"):
        declarations = rule(selector)
        assert "overflow-wrap:anywhere" in declarations.replace(" ", ""), \
            f"{selector} must wrap long unbreakable values (got: {declarations.strip()})"
    # a flex child also needs to be allowed to shrink below its content
    assert "min-width:0" in rule("#detail .kv>*").replace(" ", "")


def test_first_table_column_keeps_a_readable_floor():
    """The flip side of ``overflow-wrap:anywhere``: unlike ``break-word`` it also feeds the
    *min-content* size — which is what makes it safe, but it also lets the auto table layout
    squeeze a column down to a couple of characters. The first column is the label (asset,
    object, requirement) and the governance tables have up to ten columns, so that is exactly
    where it happened: 'RSA-2048' shredded into three lines. The floor is what keeps the two
    rules compatible, so it belongs to the same guard."""
    style = re.search(r"<style>(.*?)</style>", _INDEX.read_text(encoding="utf-8"), re.DOTALL)
    css = re.sub(r"/\*.*?\*/", "", style.group(1), flags=re.DOTALL).replace(" ", "")
    m = re.search(r"th:first-child,td:first-child\{([^}]*)\}", css)
    assert m, "first table column has no min-width floor"
    assert re.search(r"min-width:\d+(ch|px|rem|em)", m.group(1)), m.group(1)


def test_help_documents_every_scan_source():
    """The in-app documentation is part of the UI; a new source must appear there as well."""
    html = _INDEX.read_text(encoding="utf-8")
    for phrase in ("Container images", "docker://", "Live endpoints", "Network captures",
                   "X.509 certificates", "Keystores", "Manual entry"):
        assert phrase in html, f"the how-it-works help does not mention {phrase!r}"


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_web_ui_suite(tmp_path):
    for name in ("stub.js", "suite.js"):
        shutil.copy(_WEBUI / name, tmp_path / name)
    (tmp_path / "app.js").write_text(_app_source(), encoding="utf-8")

    proc = subprocess.run(["node", str(tmp_path / "suite.js")],
                          capture_output=True, check=False, text=True, timeout=120, cwd=tmp_path)
    print(proc.stdout)
    assert proc.returncode == 0, f"web UI suite failed:\n{proc.stdout}\n{proc.stderr}"
