"""Validate a CBOM document against the official CycloneDX 1.7 JSON schema.

The bundled schema (`schema/bom-1.7.schema.json`) references `cryptography-defs.schema.json`
(the CBOM crypto definitions, split out into their own file in 1.7), `spdx.schema.json`
and `jsf-0.82.schema.json`; all four are shipped and wired into a `referencing`
registry so validation works fully offline. Requires the optional `jsonschema`
dependency (install with `pip install -e ".[validate]"`).
"""
from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources

_SCHEMA_PKG = "shorsight.cbom.schema"
_SCHEMA_FILES = ["bom-1.7.schema.json", "cryptography-defs.schema.json",
                 "spdx.schema.json", "jsf-0.82.schema.json"]


def _load(name: str) -> dict:
    return json.loads(resources.files(_SCHEMA_PKG).joinpath(name).read_text("utf-8"))


@lru_cache(maxsize=1)
def _validator():
    try:
        from jsonschema import Draft7Validator
        from referencing import Registry, Resource
    except ModuleNotFoundError as e:  # pragma: no cover
        raise RuntimeError(
            "CBOM validation needs the 'jsonschema' package: "
            "pip install -e \".[validate]\""
        ) from e

    schemas = [_load(f) for f in _SCHEMA_FILES]
    registry = Registry().with_resources(
        [(s["$id"], Resource.from_contents(s)) for s in schemas]
    )
    return Draft7Validator(schemas[0], registry=registry)


def validate_cbom(doc: dict) -> list[str]:
    """Return a list of human-readable schema violations ([] means valid)."""
    validator = _validator()
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    out = []
    for e in errors:
        loc = "/".join(str(p) for p in e.path) or "<root>"
        out.append(f"{loc}: {e.message}")
    return out
