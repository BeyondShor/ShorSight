"""Crypto Inventory (M6): visualize a CBOM.

Two entry points share one UI template (`static/index.html`):
  * `serve()`          — a local web server that loads/uploads CBOMs and can run scans.
  * `build_workbook()` — exports a CBOM (+ governance) as a multi-sheet .xlsx workbook.
"""
from .workbook import build_workbook

__all__ = ["build_workbook"]
