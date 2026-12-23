# ShorSight

**Cryptography inventory & post-quantum readiness.** ShorSight finds the cryptography across your systems — source code, certificates, TLS/SSH configuration, keystores, network traffic, live SSH/TLS endpoints and **container images** — turns it into a standard **CycloneDX CBOM**, and tells you what's quantum-safe, what's weak, and where you stand against a compliance policy.

*by [Beyond Shor](https://beyond-shor.eu).*

---

## Contents

- [Why](#why) · [What it does](#what-it-does) · [Install](#install)
- [**Command-line usage**](#command-line-usage) — the full reference
- [Detection](#detection): [source code](#source-code) ·
  [beyond source code](#crypto-beyond-source-code) ·
  [live endpoints](#live-endpoints-netscan--the-deployed-reality) ·
  [container images](#container-images-docker--what-actually-ships)
- [Assessment](#assessment-cve--cwe) · [Governance](#governance) ·
  [Web app & workbook](#the-web-app--workbook)
- [Output](#output-cyclonedx-cbom) · [Accuracy](#accuracy) ·
  [Extending it](#extending-it) · [License](#license)

## Why

NIST has finalised the first post-quantum standards (ML-KEM, ML-DSA, SLH-DSA) and regulators now expect organisations to **inventory their cryptography** and plan the migration. You can't migrate what you can't see. ShorSight builds that inventory and the governance around it — in one tool, offline, with a machine-readable output.

## What it does

- **Scans nine languages, semantically** — Python, JavaScript/TypeScript, Java, Go,
  PHP, Rust, C#, C and C++. Each has a dedicated detector that resolves imports, types
  and call arguments (not regex), so it tells *using* `AES-256-GCM` apart from merely
  mentioning it, and reads real key sizes/curves from the code (`RSA-2048`, `EC-P384`),
  also when they sit behind a constant. Twelve more languages (Kotlin, Swift, Ruby, Scala, …)
  are read as text, with a lower confidence grade.
- **Says what it could not read** — every scan lists the files it parsed, the ones it only read
  as text and the ones it skipped, so an empty result is not mistaken for a clean one.
- **Goes beyond source code** — X.509 certificates, server, cloud and VPN configs, scripts, keystores, network
  captures, live SSH/TLS endpoints, **container images** (installed crypto libraries with
  exact versions) and a manual / CBOM-import path.
- **Scans mail, directory and database services too** — SMTP/Submission, IMAP, POP3, FTP, LDAP
  and PostgreSQL are upgraded with STARTTLS and then probed like any TLS port; a service that
  offers no upgrade is reported as cleartext.
- **Sees post-quantum hybrids** — `X25519MLKEM768`, `SecP256r1MLKEM768`,
  `SecP384r1MLKEM1024` (RFC 10024), `mlkem768x25519-sha256` and `sntrup761x25519` are one
  quantum-safe asset each, not "X25519 plus something". A live TLS scan asks the server
  which **TLS 1.3 key-exchange groups** it accepts and prefers — the post-quantum signal
  the cipher suite does not carry — with no ML-KEM code of its own.
- **Assesses every asset** on two axes — **classical** (secure / weak / broken) and
  **quantum** (safe / unsafe) — plus version-precise **CVE/CWE** matching.
- **Governs** — checks the inventory against the **BSI TR-02102** (parts 1, 2 and 4,
  version 2026-01) with a dated migration timeline, runs a **Mosca quantum-risk** model, and
  scores **crypto-agility maturity (CAMM)**.
- **Outputs a CycloneDX 1.7 CBOM** (schema-validated) with all four crypto-asset types —
  **algorithms** (with OID + inferred cryptographic function), **protocols** (type, version,
  negotiated cipher suites), **certificates** (referencing the keys they certify) and
  **related crypto material** (private keys, IVs, salts) — plus an interactive web app, a
  multi-sheet **`.xlsx` workbook**, and **SARIF** for CI code scanning.

## Install

```bash
pipx install "shorsight[all]"      # or: pip install "shorsight[all]"
```

Requires **Python ≥ 3.10**; the package is platform-independent (Linux, macOS, Windows). Each
release is also attached to its [GitHub release](https://github.com/BeyondShor/ShorSight/releases)
as a wheel. **Step-by-step installation, including Windows, offline installs and the optional
system tools, is in [INSTALL.md](https://github.com/BeyondShor/ShorSight/blob/main/INSTALL.md).**

---

# Command-line usage

Everything ShorSight does is reachable from one command. The general shape is:

```
shorsight <command> [targets/file] [options]
```

`shorsight --help` lists the commands, `shorsight <command> --help` documents one.

| Command | What it does |
|---|---|
| [`scan`](#shorsight-scan) | build a CBOM from paths, git URLs, container images, captures |
| [`netscan`](#shorsight-netscan) | build a CBOM from **live** SSH/TLS endpoints |
| [`validate`](#shorsight-validate) | check a CBOM against the CycloneDX 1.7 schema |
| [`merge`](#shorsight-merge) | combine several CBOMs into one inventory |
| [`export`](#shorsight-export) | write a multi-sheet `.xlsx` workbook |
| [`policy init`](#shorsight-policy-init) | seed an editable `governance.json` |
| [`policy update`](#shorsight-policy-update) | bring an existing `governance.json` up to the bundled TR-02102 revision |
| [`compliance`](#shorsight-compliance) | check the inventory against the policy (+ SARIF) |
| [`risk`](#shorsight-risk) | Mosca quantum-risk analysis — `--interview` fills in the inputs |
| [`camm`](#shorsight-camm) | crypto-agility maturity — `--interview` walks the questionnaire |
| [`enrich`](#shorsight-enrich) | stamp the governance answers into a CBOM |
| [`govern`](#shorsight-govern) | all three governance analyses at once |
| [`diff`](#shorsight-diff) | compare two CBOMs: what is gone, what is new, what got worse |
| [`serve`](#shorsight-serve) | the local web app: load, scan and explore inventories in the browser |

## A five-minute tour

```bash
# 1. inventory a project -> CBOM
shorsight scan ./my-service -o cbom.json

# 2. look at it, and check it against BSI TR-02102
shorsight compliance cbom.json

# 3. see the quantum exposure
shorsight risk cbom.json

# 4. explore it in the browser
shorsight serve
```

That is the whole loop: **scan → CBOM → govern**. The CBOM in the middle is the interface — every other command reads it, and so does the web app.

---

## `shorsight scan`

Builds a CBOM from one or more targets. Targets of different kinds can be combined in a single command and land in **one** inventory.

```bash
shorsight scan <target> [<target> …] [-o cbom.json] [options]
```

| Target form | Example |
|---|---|
| local directory or file | `./service`, `/etc/ssh/sshd_config` |
| git URL (shallow-cloned into a temp dir) | `https://github.com/your-org/service.git` |
| container image from a registry | `docker://nginx:1.27`, `podman://alpine:3.20` |
| container image, local export (offline) | `oci-archive:/tmp/service.tar` |
| network capture | `capture.pcap`, `capture.pcapng` |
| an existing CBOM, or a manual asset file | `other-cbom.json`, `crypto-assets.json` |

```bash
# a local project
shorsight scan ./service -o cbom.json

# a remote repository (needs `git`)
shorsight scan https://github.com/your-org/service.git -o cbom.json

# add live, version-precise CVE assessment
shorsight scan ./service --assess -o cbom.json

# a container image: installed crypto libraries, baked-in certs, shipped config
shorsight scan docker://nginx:1.27 -o cbom.json
shorsight scan oci-archive:/tmp/service.tar        # offline, no runtime needed

# several sources at once -> ONE inventory
shorsight scan ./api ./web docker://api:1.4 capture.pcap -o cbom.json

# scan and schema-validate in one step
shorsight scan ./service --validate -o cbom.json
```

### Options

| Option | Effect |
|---|---|
| `-o, --output FILE` | write the CBOM here. **Default: stdout** |
| `-l, --language KIND` | restrict to one artifact kind (see below) |
| `--assess` | look CVEs up online (cached); without it, only offline CWEs are resolved |
| `--cve-source {osv,nvd}` | CVE backend for `--assess`. Default `osv` |
| `--refresh-cves` | ignore the CVE cache for this run (entries otherwise expire after 24 h) |
| `--validate` | validate the produced CBOM against the CycloneDX 1.7 schema |
| `--config FILE` | stamp a `governance.json` overlay into the CBOM (MV-CBOM record) |
| `--compact` | emit single-line JSON instead of the default pretty-printed form |
| `--no-summary` | suppress the human-readable summary |
| `--no-progress` | suppress the progress bar |

`-l/--language` accepts a parsed language (`python`, `javascript`, `java`, `go`, `php`, `rust`,
`csharp`, `c`, `cpp`), a language read as text (`kotlin`, `swift`, `ruby`, … — `scan --help` lists
them all) or a non-code source kind (`certs`, `configs`, `keystores`, `manual`, `installed`). It is most useful on a container image, whose system trust store can
otherwise contribute a few hundred certificate assets:

```bash
shorsight scan docker://nginx:1.27 -l installed -o libs.json   # just the packages
shorsight scan ./service -l certs -o certs.json                # just the X.509 certs
```

### What you see while it runs

A repository scan indexes the tree first, so the progress bar reports real work against a real denominator — how many of the repo's files have been read:

```
service: [████████████████████········]  71.4%  750/1050 files
```

Scanning several targets numbers them (`[2/3] api: …`) and leaves a line per finished source. The bar is drawn on **stderr** and only when that is a terminal, so `shorsight scan ./service > cbom.json` still writes clean JSON to stdout and a redirected log stays readable. Disable it with `--no-progress` or `SHORSIGHT_NO_PROGRESS=1`.

Afterwards a summary is printed (also on stderr — `--no-summary` turns it off):

```
=== Crypto inventory summary ===
sources             : 1 service (local)
parsed              : python 1
read as text        : ruby 1
NOT read            : Nim 1, Zig 1
  -> files listed as NOT read may contain cryptography that is missing here
distinct algorithms : 5
  quantum-safe      : 2
  quantum-unsafe    : 3
  quantum-unknown   : 0
  classical broken  : 1
  classical weak    : 1
libraries detected  : 2 (Python stdlib (hashlib), pyca/cryptography)
sinks (network I/O) : 0
algorithms          : AES-GCM, EC-P384, MD5, RSA-1024, SHA-256
```

The lines `parsed`, `read as text` and `NOT read` are the coverage report. If a language parser is not installed, its files appear under `NOT read` with the extra that is missing.

### Manual entry: crypto no scanner reaches

Declare HSMs, mainframes and hardware in a `crypto-assets.json` and pass it as a target. Unknown algorithms are kept and placed in quantum risk, never assumed safe.

```json
{ "assets": [
  { "algorithm": "RSA-2048",    "where": "Thales Luna HSM", "note": "root CA signing key" },
  { "algorithm": "AES-256-GCM", "where": "mainframe DB2 TDE" },
  { "protocol":  "TLS1.2",      "where": "legacy payment gateway" }
] }
```

```bash
shorsight scan ./service crypto-assets.json -o cbom.json
```

---

## `shorsight netscan`

Actively scans **live** SSH/TLS endpoints — what a deployed service really offers today, as opposed to what the code intends.

```bash
shorsight netscan host.example.com:443 -o cbom.json   # a single endpoint
shorsight netscan 10.0.0.0/24 -o cbom.json            # a subnet (needs nmap)
shorsight netscan --local                             # your own subnet, auto-detected
```

| Option | Effect |
|---|---|
| `--local` | also scan the auto-detected local subnet |
| `-y, --yes` | skip the authorization prompt (**required** non-interactively) |
| `--no-tools` | use only the built-in probe, ignoring `ssh-audit` / `testssl.sh` |
| `--no-nmap` | skip nmap discovery (explicit `host:port` targets only) |
| `-o`, `--assess`, `--cve-source`, `--refresh-cves`, `--validate`, `--config`, `--compact`, `--no-summary` | as for `scan` |

For every TLS endpoint, `netscan` also runs a **key-exchange group probe**: one TLS 1.3
ClientHello per group with an empty `key_share`, which a server must answer with a
HelloRetryRequest naming the group if it supports it (RFC 8446 §4.1.4). No key share is ever
computed, so the probe works without any post-quantum library. The result is the server's
accepted group set and its preferred group:

```
algorithms : …, EC-P256, FFDHE-2048, TLS1.3, X25519, X25519MLKEM768 (preferred), …
```

**Authorization.** `netscan` connects to and enumerates live services, so it is gated behind an explicit acknowledgement: a `[y/N]` prompt on the CLI, a required checkbox in the web UI. In a non-interactive session (a script, a pipeline) the gate can *only* be passed with `--yes`. A range larger than a `/16` is refused unless forced. **Only scan systems you own or are explicitly authorized to test — unauthorized scanning may be illegal.**

---

## `shorsight validate`

Validates a CBOM against the bundled official CycloneDX 1.7 schema. Exits `0` when valid, `1` when not — so it drops straight into a pipeline.

```bash
shorsight validate cbom.json
```

## `shorsight merge`

Combines several CBOM files into one inventory, de-duplicating assets while keeping every occurrence and source. Useful for fanning a scan out across machines and joining the results afterwards.

```bash
shorsight merge api.json web.json db.json -o inventory.json
```

## `shorsight diff`

Compares two CBOMs of the same system and answers the question a migration keeps asking: is it getting better? It lists removed, added and changed assets and new CVEs, and counts the places with broken and with quantum-vulnerable cryptography before and after.

```bash
shorsight diff cbom-june.json cbom-december.json
shorsight diff main.json branch.json --fail-on-new     # exit code 1 if a new risk appeared
```

If the two CBOMs come from different ShorSight or knowledge-base versions or cover different sources, the output says so, because a change may then come from the scanner and not from your code. Assets are compared by their exact name: if RSA-1024 becomes RSA-3072, the first is gone and the second is a new quantum risk, which `--fail-on-new` reports. `--json` prints the result for further processing, `--config` applies a `governance.json`.

## `shorsight export`

Writes a multi-sheet `.xlsx` workbook (Overview, Inventory, Libraries & Network, Compliance, Risk, Maturity) that opens in Excel or LibreOffice — written with the standard library, so there is no runtime dependency.

```bash
shorsight export cbom.json -o shorsight.xlsx
shorsight export cbom.json --config governance.json -o shorsight.xlsx
```

## `shorsight policy init`

Seeds an editable `governance.json`. This one file drives every governance analysis and the web app's governance tabs.

```bash
shorsight policy init -o governance.json               # BSI TR-02102 (default)
shorsight policy init --standard blank -o custom.json  # an empty skeleton
```

## `shorsight policy update`

A `governance.json` embeds its own copy of the policy, so a newer bundled TR-02102 template
(for example the BSI's note on Classic McEliece, published 2026-10-01) does not reach an existing file
by itself. Commands that read the file print a note when its policy revision is older than
the bundled one. This command swaps in the bundled policy and keeps everything else (assets,
components, treatments, waivers, risk settings, CAMM answers).

```bash
shorsight policy update --config governance.json
shorsight policy update --config custom.json --force   # also replaces a custom policy
```

## `shorsight compliance`

Checks the inventory against the policy. Each violation cites the policy clause it breaks. Exits `1` when non-compliant.

```bash
shorsight compliance cbom.json
shorsight compliance cbom.json --config governance.json
shorsight compliance cbom.json --sarif compliance.sarif   # for CI code scanning
```

```
NON-COMPLIANT against BSI TR-02102: 3 violation(s) of 15 algorithms
  [KEY_SIZE] FFDHE-2048: FFDHE-2048 key size 2048 < required 3000  (example.org:443)  ⟶ TR-02102-1 Table 2.2 …
  [NOT_ALLOWED] X25519: X25519 is not on the recommended list  (example.org:443)
  …
Policy notes (do not affect compliance): 1
  X25519MLKEM768: Quantum-safe hybrid, but its classical part X25519 is not among the
  BSI-recommended groups (TR-02102-2 Table 10, TR-02102-4). For strict BSI conformity offer
  SecP256r1MLKEM768 or SecP384r1MLKEM1024 as well.

Migration timeline (dated transitions): 9
  by 2031: TLS1.2 — TLS1.2 recommended until 2031; move to TLS 1.3 with a hybrid post-quantum key exchange
  by 2035: ECDSA — ECDSA recommended until 2035; plan migration to a quantum-safe (hybrid) scheme
```

`--sarif` additionally writes SARIF 2.1.0, so violations annotate the offending `file:line` in GitHub/GitLab code scanning.

## `shorsight risk`

The Mosca quantum-risk analysis: which assets are a problem *today* (acute) and which become one before a cryptographically relevant quantum computer arrives (`X + Y > Z`).

```bash
shorsight risk cbom.json --config governance.json
```

How it decides:

- **Role.** RSA and the plain elliptic curves can sign or encrypt. What each source does with the key (certificate key usage, cipher suite, call) decides; without evidence, the stricter reading applies. Recorded traffic can be decrypted later, a signature cannot be forged retroactively, so only confidentiality counts the shelf life X.
- **Three CRQC years.** Nobody knows the date, so one number is not enough: 2030 for signatures, 2035 for confidentiality and 2040 as the late case, all editable in `governance.json`. A finding that is too late even in the late case ranks highest. The **tipping year** (today + X + Y) says from which CRQC year on you would be in time.
- **One deadline.** The earlier of Mosca's date (Z − X) and the last year the policy recommends the algorithm.
- **Certificates.** A 90-day certificate disappears by renewal. A root certificate that is valid beyond the CRQC year has to be replaced.
- **Libraries.** A CVE is a risk of the library that has to be updated, not of every algorithm in it.
- **Status.** `hybrid` and `not-applicable` take the quantum risk off. `pqc-only` does not, as long as the scan still finds the algorithm.

### `--interview` — filling in what a scanner cannot know

The analysis needs judgements no scan can make: how long the data must stay secret (X), how long a migration takes (Y), who owns the risk, what a failure would cost, and what you decided to do about each risk object. `--interview` asks for them one question at a time and writes the answers into the `--config` file:

```bash
shorsight risk cbom.json --config governance.json --interview
```

It runs in four sections, each skippable at its prompt:

| Section | Asks about |
|---|---|
| `global` | the CRQC horizons Z (separately for confidentiality and signatures), and the default X and Y. The late case (`crqcYearLate`) is changed in the file |
| `assets` | per scanned source: owner, risk owner, data classification, criticality, shelf-life X, migration time Y, the four **security objectives** (1–4) and the **economic damage** (1–4) |
| `components` | per algorithm: migration status, and whether replacing it depends on a vendor |
| `treatments` | per *(source × algorithm)* risk object: the treatment (avoid / reduce / transfer / accept), its justification, and who decided |

```bash
shorsight risk cbom.json --config governance.json --interview --only assets
shorsight risk cbom.json --config governance.json --interview --write-cbom enriched.json
```

**How it behaves.** Enter keeps the current value, `?` explains the question, `-` clears a value, `q` stops and keeps everything answered so far. Accepting a default writes *nothing*, so a run can be repeated, resumed, or walked through without touching the file. That matters most for the treatments: an untouched risk object stays undecided rather than being recorded as a decision nobody made. The impact-4 guardrail reaches the prompt too — where the impact is existential, only *avoid* and *reduce* are offered.

Answering the `assets` section is what turns a **provisional** impact (guessed from criticality) into a **confirmed** one, which is what the risk matrices need.

## `shorsight enrich`

Stamps the `governance.json` answers into a CBOM, so the exported document carries the whole MV-CBOM record and can be read without the config beside it.

```bash
shorsight enrich cbom.json --config governance.json -o enriched.json
```

It adds, as CycloneDX `properties` — the result stays schema-valid, and re-running is idempotent — per crypto asset: the owner, data classification, migration status, vendor dependency and the recorded **risk treatments**; and in `metadata`: a per-source governance registry (ownership, X/Y, security objectives, economic damage), the **risk parameters**, and the **CAMM assessment** with its level.

**The stamp is read back.** Every analysis first recovers what the document carries, so an enriched CBOM reproduces the same risk classification and maturity level *on its own* — hand one file to a colleague and they see what you saw, without your `governance.json`:

```bash
shorsight risk enriched.json          # same verdict as with --config governance.json
shorsight camm enriched.json
```

A `governance.json` you *do* pass still wins per value — it is the live working copy, while the document holds the state as of its export. The web app adopts the carried record on load too, so its Risk Management and Maturity editors show the same values the tabs compute with.

## `shorsight camm`

Scores crypto-agility maturity (CAMM levels 0–4) and names the requirements standing between you and the next level.

```bash
shorsight camm cbom.json --config governance.json
```

### `--interview` — the questionnaire in the terminal

Walks the 25 CAMM requirements one at a time — the same questionnaire the web app shows — and writes the answers into the `--config` file:

```bash
shorsight camm cbom.json --config governance.json --interview
```

Each question shows the requirement and your current answer; `?` prints the acceptance criterion, and the answer is `met` / `partial` / `no` plus an optional note.

Requirements ShorSight can evidence from the inventory itself are **skipped by default** and shown with the tool's own verdict. Where the evidence is conclusive — the inventory exists, the algorithms carry unique identifiers — it counts as **met** and holds nothing back. Where it only *supports* the requirement (system knowledge, the stored policy, algorithm exclusion — whose enforcement stays organisational) it is deliberately reported as **partial**, and because the model is staged (every requirement of a level must be met) those are what keep a level out of reach until you confirm them by hand. `--all` asks the evidenced ones anyway. `--write-cbom FILE` also writes the enriched CBOM.

## `shorsight govern`

Runs all three analyses and prints one summary. Exits `1` if the inventory is non-compliant or carries acute risk — the check to put in CI.

```bash
shorsight govern cbom.json --config governance.json
shorsight govern cbom.json --config governance.json -o governance-result.json
```

```
=== Governance summary ===
  Compliance : 6 violation(s) (BSI TR-02102)
  Risk       : acute=5 quantum=4 none=5 (CRQC 2035)
  CAMM       : Level 0 (Initial)
```

### The whole loop, console only

Nothing here needs the web app — scan, fill in the judgements, evaluate, export:

```bash
shorsight scan ./service -o cbom.json                                  # discover
shorsight policy init -o governance.json                               # seed the policy
shorsight risk cbom.json --config governance.json --interview          # the risk inputs
shorsight camm cbom.json --config governance.json --interview          # the questionnaire
shorsight govern cbom.json --config governance.json                    # evaluate
shorsight enrich cbom.json --config governance.json -o final-cbom.json # one document
shorsight export final-cbom.json --config governance.json -o report.xlsx
```

The `governance.json` is the single source of truth throughout: the web app reads and writes exactly the same file, so the two ways of working are interchangeable.

## `shorsight serve`

Launches the local web app and opens a browser.

```bash
shorsight serve                              # http://127.0.0.1:8000
shorsight serve --port 9000 --no-browser
```

| Option | Effect |
|---|---|
| `--host HOST` | bind address. Default `127.0.0.1` |
| `--port PORT` | port. Default `8000` |
| `--no-browser` | do not open a browser |

The server binds to localhost only and refuses cross-origin requests — treat it as a local developer tool, not a shared service.

**Run it from the environment where ShorSight is installed.** With a pipx or global install the `shorsight` command is already on your `PATH`. With a **venv** install, activate it first (`source .venv/bin/activate`, or run `./.venv/bin/shorsight serve`) — otherwise the command isn't found. The same environment must also see `nmap`/`testssl.sh` for a browser network scan, and `docker`/`podman`/`skopeo` for a browser image scan.

---

## Exit codes

Every command uses the same convention, so `shorsight … && next-step` behaves:

| Code | Meaning |
|---|---|
| `0` | success — and, for the governance commands, a clean verdict |
| `1` | the analysis ran and the answer is negative: invalid CBOM (`validate`), non-compliant (`compliance`), non-compliant or acute risk (`govern`), new risk (`diff --fail-on-new`), scan aborted at the authorization prompt (`netscan`) |
| `2` | the command could not run: bad argument, unreadable input, unwritable output, busy port |
| `130` | interrupted with Ctrl-C |

## Automation notes

- **stdout carries data, stderr carries commentary.** With no `-o`, the CBOM goes to
  stdout while the progress bar, the summary and all warnings go to stderr — so
  `shorsight scan ./service --compact > cbom.json` and
  `shorsight scan ./service | jq '.components | length'` both work.
- **The progress bar disables itself** when stderr is not a terminal, and when `CI` is
  set. `SHORSIGHT_NO_PROGRESS=1` turns it off everywhere.
- **`--assess` is the only command that goes online** (OSV/NVD lookups, cached under
  `~/.cache/shorsight/`), apart from cloning a git URL, pulling an image and `netscan`
  itself. Everything else runs fully offline. Cache entries expire after 24 hours
  (`SHORSIGHT_CVE_CACHE_HOURS`, `0` = always refetch). If a lookup fails, the expired entry
  is used as a fallback and a note says so.

A minimal CI gate:

```bash
shorsight scan . --assess -o cbom.json --no-summary
shorsight compliance cbom.json --config governance.json --sarif compliance.sarif
shorsight govern cbom.json --config governance.json   # exit 1 fails the build
```

---

# Detection

## Source code

Each language has its own tree-sitter (or AST) detector that resolves the meaning of a symbol, then matches it against a data-driven **knowledge base** (`knowledge/data/algorithms.json`, `libraries.json`): a resolved crypto API or type, a normalised algorithm string, a JOSE/JWT token (`RS256` ⇒ RSA + SHA-256), a cipher-suite name, or a network sink. Raw spellings are normalised separator-insensitively, so `AES-256-GCM`, `aes256gcm` and `AES_256_GCM` collapse to one canonical asset that carries the assessment. Key sizes, curves and algorithm names are read from literals and from constants that are assigned exactly once; when the value stays open, the finding falls back to the generic algorithm and is marked accordingly. Sentences ("RSA is not supported") and comparisons (`if (name == "MD5")`) are mentions, not uses, and are left out. A hash marked `usedforsecurity=False` stays in the inventory but counts as no risk.

| How | Languages |
|---|---|
| parsed | Python, JavaScript/TypeScript, Java, Go, PHP, Rust, C#, C, C++ |
| read as text (`name-only`) | Kotlin, Scala, Groovy, Swift, Objective-C, Dart, Ruby, Elixir, Perl, PowerShell, Visual Basic, SQL |

Text languages are matched only where the file uses a crypto API, without comments. Everything else is listed as not read in the scan summary, the web app, the workbook and the CBOM (`crypto:coverage`).

Every finding carries a **confidence grade** — `literal` (a value read straight from the code) > `resolved` (identified via an import/type/symbol) > `name-only` (a bare name matched) — and an asset shows the strongest grade across its occurrences, so heuristic hits can be filtered. **Test files are skipped** (`*.test.*`, `*.spec.*`, `test/` dirs …).

## Crypto beyond source code

A real organisation's crypto lives largely *outside* application code. ShorSight reads these sources directly and folds them into the same inventory (so they get the same assessment, compliance and risk), each with its own provenance:

| Source | What it reads |
|--------|---------------|
| **X.509 certificates** (`.pem`/`.crt`/`.cer`/`.der`) | public-key algorithm & size, signature algorithm, subject + validity — **EXPIRED** flagged |
| **Server configs** (`sshd_config`, nginx, Apache, HAProxy, Caddy, Traefik, Postfix, `openssl.cnf`, `java.security`, Spring) | enabled protocol versions (TLS 1.0/SSLv3 flagged), cipher suites and OpenSSL grades such as `HIGH`, KEX, MACs, curves, JWT algorithms |
| **Cloud and cluster** (Terraform, Kubernetes ingress, cert-manager) | key types and sizes, KMS key specs, AWS load-balancer TLS policies |
| **VPN** (OpenVPN, strongSwan/IPsec, WireGuard) | ciphers, integrity, Diffie-Hellman groups; the fixed algorithms of WireGuard |
| **Commands** in shell scripts, Dockerfiles, Makefiles and CI files | `openssl`, `ssh-keygen`, `keytool`, `gpg`, `curl`, `sha256sum` and relatives |
| **Keystores** (`.p12`/`.pfx`, Java `.jks`/`.keystore`, `.key`) | key type & size and embedded certs — private-key material is never read |
| **Network captures** (`.pcap`/`.pcapng`) | TCP-reassembled handshakes: TLS suite+version, SSH banner+KEXINIT, QUIC, IKEv2, cleartext ports |
| **Live endpoints** (`netscan`) | the crypto a deployed SSH/TLS service *actually offers* — protocol-version support, cipher/KEX/MAC/host-key algorithms, and the served certificate |
| **Container images** (`docker://…`) | what actually ships: installed crypto libraries with **exact** versions (apk/dpkg/rpm, `*.dist-info`, `node_modules`, JARs), baked-in certificates and keys, and the shipped TLS/SSH configuration |
| **Manual entry / CBOM import** | declare what no scanner reaches (HSMs, mainframes, hardware), or import an existing CycloneDX CBOM |

## Live endpoints (`netscan`) — the deployed reality

Source code and captures show what an app *intends* and what was *observed once*; a live scan shows what a deployed service **actually offers today** (a server may still accept TLS 1.0 even though the code says 1.3). The pipeline mirrors how you'd do it by hand:

```
nmap  (discover + fan out open SSH/TLS ports)
  └─▶  ssh-audit -j / testssl.sh --json   (authoritative per-service enumeration)
        └─▶  nmap --script +ssl-enum-ciphers,+ssl-cert / +ssh-hostkey
              (full offered-suite matrix per TLS version, no extra dependency)
              └─▶  built-in ssl/ssh probe   (dependency-free fallback)
  +  TLS 1.3 key-exchange group probe   (always, additive: hybrid PQC groups, preference)
                    └─▶  CBOM  (source_kind: endpoint — merges with every other source)
```

**Mail, directory and database services** that start in plaintext are upgraded first and then
probed like any TLS port: SMTP and Submission (`STARTTLS`, ports 25/587), IMAP (143), POP3 (`STLS`,
110), FTP (`AUTH TLS`, 21), LDAP (StartTLS extended operation, 389) and PostgreSQL (`SSLRequest`,
5432) — on their well-known ports, from nmap's service detection, or, on any other port, from the
server's plaintext greeting. testssl.sh gets `--starttls`, nmap's scripts upgrade by themselves. A
service that does not offer the upgrade is reported as cleartext (`Cleartext-SMTP`, CWE-319).

A single `host:port` is probed directly (for a non-standard port a banner peek decides whether it speaks SSH or TLS, rather than guessing from the port number); a **host or CIDR** is handed to nmap first to discover which hosts have SSH/TLS open, then each is enumerated. `ssh-audit` / `testssl.sh` are used automatically when on `PATH`; without them nmap's own crypto scripts enumerate every accepted cipher suite per protocol version plus the negotiated group, and without nmap the built-in probe reads the TLS version-support matrix + served certificate and the SSH KEXINIT name-lists. The served certificate flows through the same X.509 parser as certs at rest, so a wire cert and a `.pem` on disk become the *same*
certificate asset.

**Out of scope (by design):** IPsec/IKE and S/MIME are *not* actively scanned — they need a passive listener or an active peer session and belong in a separate tool (you can still capture IPsec/IKEv2 in a `.pcap`, or ingest an S/MIME certificate as a file).

## Container images (`docker://…`) — what actually ships

A repository states an *intention*; an image is what runs. ShorSight exports the image, flattens its layers (whiteouts applied) and then runs the **whole** pipeline over the result — so baked-in certificates and keys, the shipped `sshd_config`/nginx configuration and any application source are inventoried in one pass.

On top of the files, it reads what is **installed** — because a deployment artefact declares nothing, yet its package manager wrote the exact version down:

| Read from | Gives |
|-----------|-------|
| `apk`, `dpkg` and `rpm` databases — **all three** rpm backends (sqlite, Berkeley DB, ndb) | the distribution's crypto libraries with exact versions (OpenSSL, GnuTLS, libgcrypt, Nettle, NSS, mbedTLS, wolfSSL, libssh, liboqs …) |
| `*.dist-info/METADATA`, `*.egg-info/PKG-INFO` | installed Python distributions |
| `node_modules/**/package.json` | installed npm packages |
| `*.jar` (`META-INF/maven/**/pom.properties`) | installed Java artefacts |

Exact versions mean **version-precise CVE matching** for crypto a manifest never mentions — for example the `OpenSSL 1.1.1k` a RHEL-8-based image still ships.

Three things it deliberately does **not** do:

- **It never runs the image.** Inventorying by executing the target's own package manager 
  would execute untrusted code from the artefact under test. Everything is read from files.
- **It never mines binaries.** No string scraping in `libcrypto.so`: what isn't in package
  metadata stays unknown instead of guessed.
- **It only reports crypto.** Packages the knowledge base doesn't know as cryptography are
  ignored — this is a cryptography inventory, not a general-purpose SBOM tool. A database that
  exists but cannot be read is reported as a scan note, never silently skipped.

Third-party *source* inside the image (`site-packages`, `node_modules`) is not scanned by the language detectors; those libraries enter the inventory through their package identity and version.

---

# Assessment (CVE / CWE)

CWE weaknesses are resolved offline (deterministic). `--assess` adds **version-precise** CVE matching across **eight ecosystems** — PyPI, npm, Maven, Go, crates.io, NuGet, Packagist and Conan (C/C++) — so a Java, Go, Rust, C# or PHP library is matched just like a Python one. Exact + transitive versions come from **lockfiles** (`poetry.lock`, `package-lock.json`, `yarn.lock`, `go.sum`, `Cargo.lock`, `packages.lock.json`,
`composer.lock`, `conan.lock`), ranges from manifests (`pyproject.toml`, `package.json`, `go.mod`, `pom.xml`, `*.csproj`, `composer.json`); each dependency is marked **direct vs transitive**. A version is queried against **OSV.dev** only when it's *exact*, so the verdict is honest:

- *exact version + CVEs* → **affected** at that version,
- *exact version + none* → **not affected** (pinned and clean),
- *unpinned (range only)* → **unknown** — no misleading match on a lower bound.

Surfaced in the CBOM as `crypto:dependencyScope` / `crypto:versionPrecision` / `crypto:cveStatus`, a spec-conformant `purl` and a CycloneDX `analysis.state`. CVEs are advisory — kept separate from the policy verdict.

**C/C++ crypto** (OpenSSL, libsodium, mbedTLS, wolfSSL, Botan, Crypto++) ships via **Conan** or **vcpkg** — and, when vendored, states its version in its own header (`opensslv.h`, `version.h`, `build_info.h`, `gcrypt.h`), which counts as exact because it is the version actually compiled in. OSV has no Conan ecosystem, so those libraries route to the CPE-based **NVD** backend automatically, even under the default `--cve-source osv`. Language *runtimes* (JCA/JSSE, the Go stdlib, `System.Security.Cryptography`, `hashlib`, Node's `crypto`) are deliberately not mapped to a package: they are not a versioned project dependency, and an unversioned query would pin every JDK/Go CVE ever filed onto a single hash function.

---

# Governance

An editable **`governance.json`** drives three deterministic analyses over the CBOM (same results in the CLI, the web app and the exported workbook):

- **Compliance** — checks the inventory against a policy: the **BSI TR-02102** recommended
  mechanisms (part 1 general, part 2 TLS, part 4 SSH, version 2026-01, plus the BSI note on
  Classic McEliece of 2026-10-01), encoded from the official documents with the table number
  behind every value, fully editable as JSON. Flags disallowed/broken algorithms, key sizes
  below the minimum, non-recommended parameter sets (ML-KEM-512, FrodoKEM-640,
  SLH-DSA-…-128s), forbidden cipher modes (AES-ECB) and weak transport protocols (TLS
  1.0/SSLv3, cleartext). Each violation **cites the policy clause**. It adds a **migration
  timeline** of dated transitions (classical key agreement until 2031, signatures until 2035
  — so RSA used only to sign gets 2035, RSA used to encrypt 2031 — DSA until 2029, TLS 1.2
  until 2031, quantum-safe by 2030 for very-high assurance), **policy notes** that do not
  decide compliance (e.g. a hybrid whose classical part the BSI does not list), **waivers**
  (accepted risk with justification + expiry), and **SARIF 2.1.0** export so violations
  annotate the offending `file:line` in CI code scanning.
- **Risk Management (Mosca + BSI 200-3)** — a **quantum exposure register** plus **two
  qualitative risk matrices** (the risk matrix of BSI-Standard 200-3, categories *gering/mittel/hoch/sehr
  hoch*), split by threat regime: an **acute** matrix (classical severity today) and a **quantum**
  matrix (Mosca urgency, `X + Y > Z`). Each risk object is an *(algorithm × asset)* tuple; a
  library with open CVEs is a risk object of its own. The
  shared **impact axis** is human-set per asset — four **security objectives** (confidentiality,
  integrity, authenticity, non-repudiation) and the **economic damage on failure** (a BIA/SBF
  complement), each 1–4; a tuple's impact is `max(role-relevant objectives, economic damage)`, and
  unassessed assets fall back to a *provisional* value flagged in the UI. Each tuple gets a
  documented **risk treatment** (avoid / reduce / transfer / accept) owned by the **risk owner**,
  with a guardrail: at **impact 4**, transfer and acceptance are barred. Per-asset shelf-life (X),
  migration time (Y), owner, migration status and crypto-agility score live here too; the strategic
  CRQC horizon **Z** stays in the **Governance** tab.
- **Maturity (CAMM)** — the [Crypto-Agility Maturity Model](https://camm.h-da.io) (levels
  0–4). What the tool can evidence is auto-filled (inventory, algorithm IDs, algorithm
  exclusion, security state); the rest is a guided questionnaire — ideal for workshops.

To update the policy for a new edition of a standard, edit
`knowledge/data/policy_tr02102.json` (or add `policy_<name>.json`) — no engine code. Every
value cites the table or section of its source ([docs/sources.md](https://github.com/BeyondShor/ShorSight/blob/main/docs/sources.md)), and
`scanner/tests/test_knowledge.py` guards the data's consistency.

---

# The web app & workbook

`shorsight serve` runs a local, dependency-free web app: load a CBOM (drag & drop), upload a `.pcap`, scan a path/GitHub URL/**container image** (`docker://name:tag`), or run a **live network scan** straight from the browser — all reachable right from the start screen, nothing has to be loaded first. It shows quantum-readiness and classical-strength charts, a filterable/sortable algorithm table, a click-through detail panel (rationale, CWEs, every `file:line` — **deep-linked to the exact line on GitHub/GitLab** for open-source repos), libraries with CVE status, network sinks, what the scan could not read, and the governance tabs with a live `governance.json` editor. Every load/scan is merged into the inventory (multi-source) and scans always look up CVEs.

A browser scan shows **the same progress the CLI does**: a strip under the header reports the stage it is in and, while files are being read, fills against the real file count (`525 / 1050 files · 50.0%`). Steps with nothing to measure — cloning a repository, exporting an image, looking up CVEs — say so and animate instead of inventing a percentage. The page polls `/api/scan-progress` on a second connection, so the scan response itself is unchanged.

`shorsight export` (or the one-click **Workbook (xlsx)** button) writes the multi-sheet `.xlsx` workbook described above.

---

# Output: CycloneDX CBOM

Every run produces a **CycloneDX 1.7 Cryptography Bill of Materials** — cryptographic-asset and protocol components with quantum/classical status, key parameters, occurrences, provenance, libraries and CVEs — validated against the bundled official schema. It adopts the **1.7 cryptography registry**: algorithms carry the standardized `algorithmFamily` and `ellipticCurve` identifiers, and certificates reference their key/signature algorithms via `relatedCryptographicAssets` (the deprecated 1.6 fields are gone) — emitted only on an exact registry match, never invented. A hybrid carries its parts in
`crypto:hybridComponents`, and the document records the **knowledge-base revision** that rated
it (`crypto:knowledgeBaseRevision`), so two CBOMs from the same tool version stay comparable
after a data-only update. The CBOM is the interface: it feeds the assessment, the governance and the UI, and interchanges with other CycloneDX tooling.

# Accuracy

ShorSight was developed in a master's thesis, and its detection was **evaluated once, in July
2026, for version 0.2.0**. A pinned corpus of 52 repositories across the nine languages was scored
for precision and recall against source-authored ground truth; on held-out repositories (not used
while building the detectors) precision was 1.000 and recall at least 0.97. The corpus is
crypto-dense (crypto libraries, JOSE/JWT), so these numbers describe code where cryptography is
explicit; code that delegates cryptography to a framework will fare worse. The other sources were
checked in kind: constructed ground truth for the certificate, config, keystore and capture parsers,
a second tool for live endpoints, and each distribution's own package manager for container images.

That evaluation is a dated snapshot, not a promise for later versions, and it is not repeated per
release. What every release does carry is its test suite, which pins the detectors' behaviour on
fixtures for each language and source.

# Extending it

The crypto knowledge is **data, not code**:

| You want to… | Edit |
|---|---|
| add/adjust an algorithm or library signature | `knowledge/data/algorithms.json`, `libraries.json` |
| update / add a compliance standard | `knowledge/data/policy_*.json` |
| add a language detector | `detectors/` (mirror an existing one) + register it |
| add a non-code source or network protocol | `detectors/…` / `network/pcap.py`, dispatch in `scanner.py` |
| add a live-scan protocol or tool adapter | `network/{tls_scan,ssh_scan,discovery}.py`, orchestrated in `network/endpoint.py` |
| teach it a distro package name or a new package database | `knowledge/data/libraries.json` (`_os_packages`) / `assessment/ospackages.py` |

The architecture in one line: **the CBOM is the boundary.** Detectors produce findings, the
builder normalises them into a CycloneDX 1.7 CBOM, and the assessment, governance and UI
layers consume *only* that CBOM — so each side can change without touching the other.
[CONTRIBUTING.md](https://github.com/BeyondShor/ShorSight/blob/main/CONTRIBUTING.md) has the development setup and the checks to run.

# License

Apache-2.0. See [LICENSE](https://github.com/BeyondShor/ShorSight/blob/main/LICENSE).
