"""Extract real algorithm parameters (key size, curve) from call arguments.

Symbol matching alone cannot tell ``RSA-1024`` from ``RSA-4096`` — both are
``rsa.generate_private_key``. This module reads the actual literal arguments
from the AST so the *size* (which drives the security assessment) is captured.

Composed algorithms reuse the curated knowledge-base entry when one exists for
the resulting canonical name (so e.g. ``RSA-2048`` stays consistent), and are
synthesized with size-derived assessment otherwise (``RSA-4096``, ``EC-P384``).
"""
from __future__ import annotations

import ast
import re
from dataclasses import replace

from ..model import ClassicalStatus, CryptoAlgorithm, QuantumStatus

# curve identifier (lower-cased) -> (pretty name, bit size)
# pretty names use the dash-free "P256" style to match the knowledge base
# (e.g. ECDH-P256 / ECDSA-P256), so composed canonicals like EC-P384 align.
_CURVES = {
    "secp192r1": ("P192", 192), "prime192v1": ("P192", 192),
    "secp224r1": ("P224", 224),
    "secp256r1": ("P256", 256), "prime256v1": ("P256", 256),
    "p-256": ("P256", 256), "p256": ("P256", 256),
    "secp256k1": ("secp256k1", 256),
    "secp384r1": ("P384", 384), "p-384": ("P384", 384), "p384": ("P384", 384),
    "secp521r1": ("P521", 521), "p-521": ("P521", 521), "p521": ("P521", 521),
    "brainpoolp256r1": ("BP256", 256), "bp-256": ("BP256", 256),
    "brainpoolp320r1": ("BP320", 320), "bp-320": ("BP320", 320),
    "brainpoolp384r1": ("BP384", 384), "bp-384": ("BP384", 384),
    "brainpoolp512r1": ("BP512", 512), "bp-512": ("BP512", 512),
    # TLS 1.3 spellings of the same curves (RFC 8734)
    "brainpoolp256r1tls13": ("BP256", 256), "brainpoolp384r1tls13": ("BP384", 384),
    "brainpoolp512r1tls13": ("BP512", 512),
}
RSA_SIZES = {512, 768, 1024, 1536, 2048, 3072, 4096, 7680, 8192, 15360, 16384}
# JWA (RFC 7518) identifiers a JOSE library or a configuration carries as strings, each
# decomposed into the primitives it entails
JWA_TOKEN = {
    "HS256": ("HMAC", "SHA-256"), "HS384": ("HMAC", "SHA-384"), "HS512": ("HMAC", "SHA-512"),
    "RS256": ("RSA", "SHA-256"), "RS384": ("RSA", "SHA-384"), "RS512": ("RSA", "SHA-512"),
    "PS256": ("RSA", "SHA-256"), "PS384": ("RSA", "SHA-384"), "PS512": ("RSA", "SHA-512"),
    "ES256": ("ECDSA", "SHA-256"), "ES384": ("ECDSA", "SHA-384"), "ES512": ("ECDSA", "SHA-512"),
    "EdDSA": ("Ed25519",),
}


# --------------------------------------------------------------------------- #
# strings that name an algorithm without using it
# --------------------------------------------------------------------------- #
_PEM_LABEL = re.compile(r"(?:-+BEGIN )?[A-Z0-9 ]*(?:PRIVATE|PUBLIC) KEY-*")
_COMPARES = {"equals", "equalsignorecase", "contentequals", "startswith", "endswith", "contains",
             "hasprefix", "hassuffix", "equalfold", "strcmp", "strcasecmp", "strncmp",
             "strncasecmp", "memcmp"}
_ARGUMENTS = {"arguments", "argument_list"}


def is_spec(text: str) -> bool:
    """True for a string that can be an algorithm name. A sentence ("MD5 is not allowed")
    mentions algorithms but uses none; only PEM labels carry spaces and still count."""
    text = text.strip()
    return " " not in text or bool(_PEM_LABEL.fullmatch(text))


def is_compared(node) -> bool:
    """True if a (tree-sitter) string literal is only compared, as in ``name.equals("MD5")``
    or ``alg == "MD5"``: such a check often exists to reject the algorithm."""
    parent = node.parent
    if parent is not None and parent.type == "argument":           # C# wraps each argument
        parent = parent.parent
    if parent is None:
        return False
    if parent.type == "binary_expression":
        return any(c.type in ("==", "!=") for c in parent.children)
    if parent.type not in _ARGUMENTS or parent.parent is None:
        return False
    callee = parent.parent.text[:parent.start_byte - parent.parent.start_byte]
    name = re.findall(rb"\w+", callee)
    return bool(name) and name[-1].decode().lower() in _COMPARES


# --------------------------------------------------------------------------- #
# constants: KEY_BITS = 1024 … generate(KEY_BITS)
# --------------------------------------------------------------------------- #
_NUMBER = re.compile(rb"(\d[\d_]*)[uUlL]*")
_LIKELY_SIZE = re.compile("|".join(f"{n // 1000}_?{n % 1000:03d}" if n > 999 else str(n)
                                   for n in sorted(RSA_SIZES)))


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(n.children)


def _first_field(node, *names):
    return next((c for c in map(node.child_by_field_name, names) if c is not None), None)


def _single(node):
    """Unwrap Go's one-element expression lists."""
    if node is not None and node.type == "expression_list" and node.named_child_count == 1:
        return node.named_children[0]
    return node


def _is_name(node) -> bool:
    return node is not None and node.type in ("identifier", "variable_name", "name")


def parse(parser, source: str):
    """Parse `source` and put the value of integer constants where they are used.

    ``#define BITS 1024`` / ``const bits = 1024`` hides the key size from a detector that
    reads literals. A name counts only if it is bound once in the file, to a plain number;
    parameters and reassigned names stay unresolved. Lines do not move."""
    data = source.encode("utf-8", "replace")
    tree = parser.parse(data)
    if not _LIKELY_SIZE.search(source):
        return tree
    values: dict[bytes, bytes | None] = {}
    uses = []
    for n in _walk(tree.root_node):
        if "parameter" in n.type:
            for c in n.children:
                if _is_name(c):
                    values[c.text] = None
            continue
        if _is_name(n) and n.parent is not None and (
                n.parent.type in (*_ARGUMENTS, "argument")
                or (n.parent.type == "pair" and n.parent.child_by_field_name("value") == n)):
            uses.append(n)
        name = _single(_first_field(n, "name", "left", "pattern", "declarator"))
        if not _is_name(name) or n.type.startswith(("function", "method", "class", "call")):
            continue
        value = _single(_first_field(n, "value", "right"))
        if value is None:                       # C# and PHP leave the initializer unnamed
            if not n.type.endswith(("variable_declarator", "const_element")):
                continue
            value = n.named_children[-1]
        number = _NUMBER.fullmatch(value.text.strip())
        found = number.group(1).replace(b"_", b"") if number else None
        values[name.text] = found if values.get(name.text, found) == found else None
    hits = [(n.start_byte, n.end_byte, values[n.text]) for n in uses if values.get(n.text)]
    if not hits:
        return tree
    for start, end, value in sorted(hits, reverse=True):
        data = data[:start] + value + data[end:]
    return parser.parse(data)


def inline_names(tree: ast.AST) -> ast.AST:
    """The same for Python, for numbers and strings: ``ALG = "md5"; hashlib.new(ALG)``.

    A default parameter value counts too, it is what runs unless the caller says otherwise."""
    values: dict[str, object] = {}
    conflict = object()

    def bind(name: str, node) -> None:
        value = conflict
        if isinstance(node, ast.Constant) and type(node.value) in (int, str):
            value = node.value
        elif isinstance(node, ast.Name):
            value = (node.id,)                  # another name: followed when it is used
        values[name] = value if values.get(name, value) == value else conflict

    literal_targets = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            for t in targets:
                if isinstance(t, ast.Name):
                    literal_targets.add(id(t))
                    bind(t.id, n.value)
        elif isinstance(n, ast.arguments):
            positional = n.posonlyargs + n.args
            defaults = [None] * (len(positional) - len(n.defaults)) + n.defaults
            for arg, default in [*zip(positional, defaults), *zip(n.kwonlyargs, n.kw_defaults)]:
                bind(arg.arg, default)
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load) \
                and id(n) not in literal_targets:
            values[n.id] = conflict

    def resolve(node):
        name = node.id if isinstance(node, ast.Name) else (
            node.attr if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and node.value.id in ("self", "cls") else None)
        value = values.get(name, conflict) if name else conflict
        for _ in range(3):
            value = values.get(value[0], conflict) if isinstance(value, tuple) else value
        value = conflict if isinstance(value, tuple) else value
        return node if value is conflict else ast.copy_location(ast.Constant(value), node)

    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            n.args = [resolve(a) for a in n.args]
            for kw in n.keywords:
                kw.value = resolve(kw.value)
    return tree


def _const_int(node: ast.AST) -> int | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, int) else None


def _name_of(node: ast.AST) -> str | None:
    """Name of a curve reference: SECP384R1(), SECP384R1, ec.SECP384R1, 'P-384'."""
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def int_kwarg(call: ast.Call, name: str) -> int | None:
    for kw in call.keywords:
        if kw.arg == name:
            return _const_int(kw.value)
    return None


def first_positional_int(call: ast.Call) -> int | None:
    for arg in call.args:
        v = _const_int(arg)
        if v is not None:
            return v
    return None


def find_curve(call: ast.Call) -> str | None:
    for node in list(call.args) + [kw.value for kw in call.keywords]:
        n = _name_of(node)
        if n and n.lower() in _CURVES:
            return n.lower()
    return None


def build_rsa(bits: int | None) -> CryptoAlgorithm:
    if not bits:
        # size not a literal in the source — do NOT assume a (safe) default,
        # which could mask a weak key; report generic RSA (size undetermined).
        return CryptoAlgorithm(
            canonical="RSA", name="RSA", primitive="pke", family="asymmetric",
            classical=ClassicalStatus.SECURE, quantum=QuantumStatus.UNSAFE,
            oid="1.2.840.113549.1.1.1",
            rationale="RSA of undetermined key size; broken by Shor's algorithm.")
    bits = int(bits)
    weak = bits < 2048
    return CryptoAlgorithm(
        canonical=f"RSA-{bits}", name="RSA", primitive="pke",
        parameter_set=str(bits), family="asymmetric",
        classical=ClassicalStatus.WEAK if weak else ClassicalStatus.SECURE,
        quantum=QuantumStatus.UNSAFE,
        cwe=["CWE-326"] if weak else [],
        rationale=(("Below the 2048-bit NIST minimum (<112-bit security); " if weak else "")
                   + "asymmetric — broken by Shor's algorithm on a quantum computer."),
        oid="1.2.840.113549.1.1.1",
    )


def build_dh(bits: int | None) -> CryptoAlgorithm:
    """Finite-field Diffie-Hellman; its modulus follows the same size rules as RSA."""
    dh = build_rsa(bits)
    return replace(dh, canonical=dh.canonical.replace("RSA", "DH"), name="DH",
                   primitive="key-agree", oid=None,
                   rationale=dh.rationale.replace("RSA", "Diffie-Hellman"))


def neutralize_ec(algo: CryptoAlgorithm) -> list[str]:
    """Split a composite EC canonical (``ECDSA-P256``/``ECDH-P256``) into the generic
    scheme plus the neutral per-curve asset (``ECDSA`` + ``EC-P256``), matching the
    corpus convention. Returns the canonical(s) to emit; pass-through otherwise."""
    if algo.name in ("ECDSA", "ECDH") and algo.parameter_set and "-" in algo.canonical:
        return [algo.name, "EC" + algo.canonical[len(algo.name):]]
    return [algo.canonical]


def build_ec(curve: str | None, primitive: str = "key-agree",
             name: str = "EC") -> CryptoAlgorithm:
    if curve is None:
        return CryptoAlgorithm(
            canonical=name, name=name, primitive=primitive, family="asymmetric",
            classical=ClassicalStatus.SECURE, quantum=QuantumStatus.UNSAFE,
            rationale=("Elliptic-curve key of undetermined size (curve not statically "
                       "determinable); broken by Shor's algorithm."),
        )
    pretty, bits = _CURVES[curve]
    weak = 0 < bits < 256
    return CryptoAlgorithm(
        canonical=f"{name}-{pretty}", name=name, primitive=primitive,
        parameter_set=str(bits), family="asymmetric",
        classical=ClassicalStatus.WEAK if weak else ClassicalStatus.SECURE,
        quantum=QuantumStatus.UNSAFE,
        cwe=["CWE-326"] if weak else [],
        rationale=(("Curve below 256-bit strength; " if weak else "")
                   + "elliptic-curve — broken by Shor's algorithm."),
    )


# OpenSSL suites without a key-exchange part (AES128-SHA): the RSA key encrypts the secret
_RSA_TRANSPORT = re.compile(
    r"^(?:(?:TLS|SSL)_RSA_(?:EXPORT_)?WITH_\w+|(?:AES(?:128|256)|CAMELLIA(?:128|256)|DES-CBC3|RC4|SEED)"
    r"-(?:GCM-|CCM8?$|CBC-)?(?:SHA\d*|MD5)?)$")


def aes_ecb(cipher: str) -> str | None:
    """ECB entry for an AES class or type name (``AES``, ``aes::Aes256``); None if not AES."""
    m = re.search(r"(?:aes|rijndael)_?(128|192|256)?(?![a-z])",
                  cipher.rsplit("::", 1)[-1], re.IGNORECASE)
    return None if m is None else f"AES-{m.group(1)}-ECB" if m.group(1) else "AES-ECB"


def rsa_use(suite: str) -> list[str]:
    """What an RSA key does in a TLS cipher suite or SSH algorithm name; [] when not stated."""
    if _RSA_TRANSPORT.match(suite.upper()):
        return ["encrypt", "decrypt"]
    if re.search(r"DHE|EDH|rsa-sha2|ssh-rsa", suite):
        return ["sign", "verify"]
    return []
