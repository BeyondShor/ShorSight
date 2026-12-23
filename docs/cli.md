[← README](../README.md)

# Command-line reference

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
  SecP384r1MLKEM1024 as well.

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

