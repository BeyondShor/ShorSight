#!/usr/bin/env python3
"""Syntax-check the inline JavaScript embedded in the inventory UI.

ShorSight ships its web UI as a single, build-free ``index.html`` with the
JavaScript inlined in ``<script>`` tags. There is no bundler step, so CI can't
lint a ``.js`` file directly. This script extracts each non-JSON ``<script>``
block and runs ``node --check`` on it (syntax validation only, no execution),
giving the same early-warning a compile step would.

Usage:
    python scripts/check_inline_js.py [path/to/index.html ...]

Exits non-zero if any block fails to parse or if ``node`` is unavailable.
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TARGETS = [REPO_ROOT / "scanner/shorsight/inventory/static/index.html"]

# script types that are NOT JavaScript and must be skipped
NON_JS_TYPES = {"application/json", "application/ld+json", "text/plain"}


class ScriptExtractor(HTMLParser):
    """Collect the text content of executable <script> blocks (line, code)."""

    def __init__(self) -> None:
        super().__init__()
        self.blocks: list[tuple[int, str]] = []
        self._capturing = False
        self._start_line = 0
        self._buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "script":
            return
        attr = {k.lower(): (v or "") for k, v in attrs}
        # Skip external scripts (src=...) and non-JS payloads (JSON data islands).
        if "src" in attr or attr.get("type", "").lower() in NON_JS_TYPES:
            return
        self._capturing = True
        self._start_line = self.getpos()[0]
        self._buf = []

    def handle_data(self, data: str) -> None:
        if self._capturing:
            self._buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._capturing:
            self.blocks.append((self._start_line, "".join(self._buf)))
            self._capturing = False


def check_file(path: Path) -> int:
    if not path.exists():
        print(f"::error:: file not found: {path}")
        return 1
    parser = ScriptExtractor()
    parser.feed(path.read_text(encoding="utf-8"))
    if not parser.blocks:
        print(f"{path}: no inline JavaScript found (nothing to check)")
        return 0

    failures = 0
    for start_line, code in parser.blocks:
        if not code.strip():
            continue
        with tempfile.NamedTemporaryFile(
            "w", suffix=".js", delete=False, encoding="utf-8"
        ) as tmp:
            tmp.write(code)
            tmp_path = tmp.name
        try:
            result = subprocess.run(
                ["node", "--check", tmp_path],
                capture_output=True,
                check=False,
                text=True,
            )
        finally:
            Path(tmp_path).unlink(missing_ok=True)
        if result.returncode != 0:
            failures += 1
            # Rewrite node's temp-file path back to the source for readable errors.
            msg = result.stderr.replace(tmp_path, f"{path} (<script> at line {start_line})")
            print(f"::error file={path},line={start_line}:: inline JS syntax error")
            print(msg, file=sys.stderr)
        else:
            print(f"{path}: <script> at line {start_line} OK")
    return 1 if failures else 0


def main(argv: list[str]) -> int:
    # Verify node is present so a missing toolchain is a clear failure, not a skip.
    try:
        subprocess.run(["node", "--version"], capture_output=True, check=True)
    except (FileNotFoundError, subprocess.CalledProcessError):
        print("::error:: node is required for the inline-JS syntax check", file=sys.stderr)
        return 1

    targets = [Path(a) for a in argv] or DEFAULT_TARGETS
    return max((check_file(t) for t in targets), default=0)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
