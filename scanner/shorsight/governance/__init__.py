"""Governance layer: compliance, Mosca risk, hybrid migration, CAMM maturity.

All analyses are pure, deterministic functions over a CBOM dict plus a
`GovernanceConfig` (loaded from a `governance.json` kept alongside the CBOM), so
they run identically in the CLI, the `serve` backend, and embedded in a report.
"""
from .absorb import absorb, overlay_from_cbom
from .config import (
                     GovernanceConfig,
                     default_config,
                     load_config,
                     refresh_policy,
                     save_config,
                     stale_policy,
                     starter_config,
)
from .engine import GovernanceResult, run
from .enrich import enrich_cbom

__all__ = [
                     "GovernanceConfig",
                     "GovernanceResult",
                     "absorb",
                     "default_config",
                     "enrich_cbom",
                     "load_config",
                     "overlay_from_cbom",
                     "refresh_policy",
                     "run",
                     "save_config",
                     "stale_policy",
                     "starter_config",
]
