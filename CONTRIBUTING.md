# Contributing to ShorSight

Thanks for your interest in ShorSight — a cryptography inventory tool that scans source
code, certificates, configurations, keystores, network captures, live endpoints and
container images into a CycloneDX CBOM, and adds a governance layer (quantum risk,
compliance, maturity) on top. Contributions of all kinds are welcome: detectors for new
languages, crypto-library signatures, bug fixes, docs.

## Development setup

ShorSight is pure Python (≥ 3.10). The core has no runtime dependencies; the optional
extras pull in tree-sitter, `cryptography`, dpkt and friends.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'      # core + all detectors + test/lint/build tools
```

## Running the checks

CI runs exactly these three. Run them locally before opening a pull request:

```bash
ruff check .                           # lint
python -m pytest scanner/tests -q      # tests (should stay green)
python scripts/check_inline_js.py      # syntax-check the inline UI JavaScript
```

The web UI (`scanner/shorsight/inventory/static/index.html`) is intentionally a single,
build-free HTML file with inlined JS — there is no bundler. The check script extracts each
`<script>` block and runs `node --check` on it, so you need Node installed for that one (CI
uses Node 20).

## Project layout (the short version)

The **CBOM is the boundary**: detectors produce findings → the builder normalises them into
a CycloneDX 1.7 CBOM → the inventory UI and the governance layer consume *only* that CBOM.
Each side can change without touching the other.

```
scanner/shorsight/
  cli.py         command-line entry point (`shorsight`)
  scanner.py     orchestration: walk a target, dispatch each file to its detector
  sources.py     acquire input (local path, git URL, container image)
  images.py      export and flatten a container image into a directory
  progress.py    the terminal progress bar for long scans
  model.py       Finding / Algorithm / Location — the internal vocabulary
  coverage.py    what a scan parsed, read as text or could not read
  detectors/     language detectors (python_ast, javascript, go, java, …), `text` for
                 languages without a parser, and the non-code ones (certs, configs,
                 commands, keystores, manual)
  knowledge/     crypto knowledge base + data/*.json (algorithms, libraries, OIDs, policy)
  assessment/    declared + installed package versions, CVE/CWE enrichment (OSV / NVD)
  network/       pcap parsing and the live endpoint scan: built-in TLS/SSH probes, the TLS 1.3
                 key-exchange group probe, STARTTLS, and nmap / ssh-audit / testssl.sh when present
  cbom/          CBOM builder, merge, JSON schema + validation
  governance/    compliance (BSI TR-02102), Mosca risk, CAMM maturity, diff, SARIF
  inventory/     stdlib-only web server, static UI, .xlsx workbook
scanner/tests/   pytest suite
```

## Adding a crypto signature or detector

- **New library/algorithm signature:** add it to `scanner/shorsight/knowledge/data/`
  (e.g. `libraries.json`, `algorithms.json`). No code change is needed for the
  symbol-matching detectors — the knowledge base is data, not code.
- **New language detector:** mirror an existing tree-sitter detector
  (`detectors/javascript.py` is a good template) and register it in `detectors/__init__.py`.
  Prefer resolving imports and reading argument literals over plain string matching.
- **New compliance standard:** add `knowledge/data/policy_<name>.json`; the engine needs no
  change.
- **Updating ratings or the policy** (a new TR-02102 version, a weakened scheme, a published
  standard): primary sources only (agency, standards body or the scheme's authors), every value
  with its document, version and table or section in `rationale` / `reference`, and the
  `_revision` (and policy `revision`) set to the date of the change.
  `scanner/tests/test_knowledge.py` guards the data's consistency.

Always add a test under `scanner/tests/` with a small fixture, and **never fabricate a key
size, curve or mode that wasn't actually observed** in the source — a finding falls back to
the generic algorithm and is marked accordingly instead. Honesty over guessing is a core
design rule, and the confidence grades (`literal` > `resolved` > `name-only`) exist to keep
it visible.

## Commit & PR conventions

- **Conventional Commits** (`feat:`, `fix:`, `chore:`, `docs:`, `test:`, `refactor:`).
- **Semantic versioning**, currently in the `0.x` line — anything may change between minors
  until `1.0`.
- Keep pull requests focused, include tests for behaviour changes, and make sure all three
  checks above are green.

## Reporting bugs / requesting features

Use the issue templates. For a detection bug, the most useful report includes the
**smallest code/config snippet** that reproduces it, and the **CBOM or CLI output** you got
versus what you expected.

For security issues, do **not** open a public issue — see [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the
[Apache-2.0 License](LICENSE).
