"""What a scan read, and what it could not read.

"No findings" is only good news if the files were understood. So every scan counts the source
files of languages without a detector and the binaries it met, and the result travels with
the CBOM (``crypto:coverage``) instead of being visible only to whoever ran the scan.
"""
from __future__ import annotations

import os
from collections import Counter

from .detectors import EXTENSIONS
from .detectors.certs import _HAS_CRYPTOGRAPHY, CERT_EXTENSIONS
from .detectors.keystores import KEYSTORE_EXTENSIONS
from .detectors.text import TEXT_LANGUAGES
from .sources import iter_source_files


def _table(**labels: str) -> dict[str, str]:
    return {f".{ext}": label.replace("_", " ") for label, exts in labels.items()
            for ext in exts.split()}


# formats that can contain cryptography and that ShorSight has no detector for
_UNREAD = _table(
    Haskell="hs", Erlang="erl", Clojure="clj cljs cljc", Lua="lua", R="r", Julia="jl", Zig="zig",
    Solidity="sol", Fortran="f90 f95", COBOL="cob cbl cpy", ABAP="abap", Pascal="pas dpr",
    Ada="adb ads", OCaml="ml mli", Nim="nim", PLSQL="pls pks pkb", CoffeeScript="coffee",
    Verilog_or_VHDL="sv vhd vhdl", Jupyter_notebook="ipynb",
    compiled_Java_or_Android="jar war ear aar class dex apk",
    compiled_binary="dll exe so dylib wasm pyc")
# read only with an optional extra installed: without it they belong in the report as well
_OPTIONAL = _table(
    JavaScript="js mjs cjs jsx ts mts cts tsx vue svelte", Java="java", Go="go", C="c h",
    Cpp="cc cpp cxx hpp hh hxx", CSharp="cs", Rust="rs", PHP="php phtml")


def survey(root: str, code_languages) -> dict:
    """Coverage of a scanned tree; `code_languages` is the language of every file parsed."""
    read = Counter(code_languages)
    skipped: Counter = Counter()
    for relpath, _ in iter_source_files(root, matches=lambda _name: True):
        ext = os.path.splitext(relpath)[1].lower()
        if ext in _UNREAD:
            skipped[_UNREAD[ext]] += 1
        elif ext in _OPTIONAL and ext not in EXTENSIONS:
            skipped[f"{_OPTIONAL[ext]} (needs shorsight[all])"] += 1
        elif not _HAS_CRYPTOGRAPHY and (ext in CERT_EXTENSIONS or ext in KEYSTORE_EXTENSIONS):
            skipped["certificate or keystore (needs shorsight[certs])"] += 1
    return {"parsed": {k: n for k, n in sorted(read.items()) if k not in TEXT_LANGUAGES},
            "heuristic": {k: n for k, n in sorted(read.items()) if k in TEXT_LANGUAGES},
            "skipped": dict(sorted(skipped.items()))}


def describe(entries) -> list[str]:
    """Human-readable lines for the coverage of one or more sources."""
    total: dict[str, Counter] = {k: Counter() for k in ("parsed", "heuristic", "skipped")}
    for entry in entries:
        for kind, counter in total.items():
            counter.update(entry.get(kind) or {})
    labels = {"parsed": "parsed", "heuristic": "read as text", "skipped": "NOT read"}
    return [f"{labels[kind]:<20}: " + ", ".join(f"{name} {n}" for name, n in c.most_common())
            for kind, c in total.items() if c]
