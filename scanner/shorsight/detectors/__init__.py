"""Language detectors. Each detector turns source into a list of `Finding`s.

To add a language (e.g. JavaScript in M3), implement a class with the same
`scan(path, source) -> list[Finding]` shape and register it here.
"""
from .python_ast import PythonDetector
from .text import TEXT_LANGUAGES, TextDetector

# language id -> detector class
DETECTORS = {
    "python": PythonDetector,
}

# file extension -> language id
EXTENSIONS = {
    ".py": "python",
    ".pyw": "python",
}

# JavaScript needs the optional tree-sitter dependency; register only if present.
try:
    from .javascript import JavaScriptDetector
    DETECTORS["javascript"] = JavaScriptDetector
    EXTENSIONS.update({ext: "javascript" for ext in
                       (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx",
                        ".vue", ".svelte", ".html", ".htm")})
except ImportError:
    JavaScriptDetector = None

# Java / Go / C / C++ / C# / Rust via one generic tree-sitter detector;
# each language registers only if its grammar is installed.
_GENERIC_EXTS = {
    "java": [".java"],
    "go": [".go"],
    "c": [".c", ".h"],
    "cpp": [".cc", ".cpp", ".cxx", ".c++", ".hpp", ".hh", ".hxx"],
    "csharp": [".cs"],
    "rust": [".rs"],
}
try:
    import importlib as _importlib

    from .generic import GRAMMARS, GenericDetector

    def _make(lang):
        return lambda kb, _l=lang: GenericDetector(_l, kb)

    for _lang, _exts in _GENERIC_EXTS.items():
        try:
            _importlib.import_module(GRAMMARS[_lang][0])     # grammar present?
        except ImportError:
            continue
        DETECTORS[_lang] = _make(_lang)
        EXTENSIONS.update({e: _lang for e in _exts})
except ImportError:
    GenericDetector = None

# Go and Java get dedicated *semantic* detectors (import/symbol resolution + arg
# literals); they override the generic registration above when the grammar is present.
try:
    from .go import GoDetector
    DETECTORS["go"] = GoDetector
    EXTENSIONS[".go"] = "go"
except ImportError:
    GoDetector = None

try:
    from .java import JavaDetector
    DETECTORS["java"] = JavaDetector
    EXTENSIONS[".java"] = "java"
except ImportError:
    JavaDetector = None

# PHP: a dedicated semantic detector (built-in crypto functions + arg/constant
# mining); no generic fallback (PHP crypto rarely uses imports).
try:
    from .php import PhpDetector
    DETECTORS["php"] = PhpDetector
    EXTENSIONS.update({e: "php" for e in (".php", ".php3", ".php4", ".php5", ".phtml")})
except ImportError:
    PhpDetector = None

# Rust: dedicated semantic detector (crate/type-name driven), overrides the generic.
try:
    from .rust import RustDetector
    DETECTORS["rust"] = RustDetector
    EXTENSIONS[".rs"] = "rust"
except ImportError:
    RustDetector = None

# C#: dedicated semantic detector (.NET BCL / BouncyCastle type-name driven), overrides generic.
try:
    from .csharp import CSharpDetector
    DETECTORS["csharp"] = CSharpDetector
    EXTENSIONS[".cs"] = "csharp"
except ImportError:
    CSharpDetector = None

# C / C++: dedicated semantic detectors (function/macro + type-name driven), override the generic.
try:
    from .c import CDetector
    DETECTORS["c"] = CDetector
    EXTENSIONS.update({".c": "c", ".h": "c"})
except ImportError:
    CDetector = None

try:
    from .cpp import CppDetector
    DETECTORS["cpp"] = CppDetector
    EXTENSIONS.update({e: "cpp" for e in (".cc", ".cpp", ".cxx", ".c++", ".hpp", ".hh", ".hxx")})
except ImportError:
    CppDetector = None

# Everything else that carries crypto often enough: read as text, graded name-only.
def _text(lang):
    return lambda kb: TextDetector(lang, kb)


for _lang, (_exts, _) in TEXT_LANGUAGES.items():
    DETECTORS[_lang] = _text(_lang)
    EXTENSIONS.update({e: _lang for e in _exts})

__all__ = [
    "DETECTORS",
    "EXTENSIONS",
    "CDetector",
    "CSharpDetector",
    "CppDetector",
    "GenericDetector",
    "GoDetector",
    "JavaDetector",
    "JavaScriptDetector",
    "PhpDetector",
    "PythonDetector",
    "RustDetector",
    "TextDetector",
]
