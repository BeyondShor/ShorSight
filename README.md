# ShorSight

[![PyPI](https://img.shields.io/pypi/v/shorsight)](https://pypi.org/project/shorsight/)
[![Python](https://img.shields.io/pypi/pyversions/shorsight)](https://pypi.org/project/shorsight/)
[![CI](https://github.com/BeyondShor/ShorSight/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/BeyondShor/ShorSight/actions/workflows/ci.yml?query=branch%3Amain)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/BeyondShor/ShorSight/blob/main/LICENSE)

**Find the cryptography in your systems, see what a quantum computer breaks, and check it against BSI TR-02102.**

ShorSight reads source code, certificates, configuration, container images and live SSH/TLS endpoints, and writes one **CycloneDX 1.7 CBOM**. From that inventory it derives policy compliance, quantum risk and crypto-agility maturity. It runs locally, on the command line or in the browser.

![A scan in the web app: inventory, the finding AES-ECB with its line of code, compliance and risk](https://raw.githubusercontent.com/BeyondShor/ShorSight/main/docs/images/web-app.gif)

*by [Beyond Shor](https://beyond-shor.eu)*

## Quick start

```bash
pipx install "shorsight[all]"      # Python 3.10 or newer; Linux, macOS, Windows

shorsight scan ./my-service -o cbom.json     # 1. inventory a project
shorsight compliance cbom.json               # 2. check it against BSI TR-02102
shorsight risk cbom.json                     # 3. see the quantum exposure
shorsight serve                              # 4. explore it in the browser
```

Windows, offline installs and the optional system tools are covered in [INSTALL.md](https://github.com/BeyondShor/ShorSight/blob/main/INSTALL.md).

**Try it** without a project of your own. The repository contains a [small sample shop](https://github.com/BeyondShor/ShorSight/blob/main/examples/demo-shop) with deliberately mixed cryptography, which is also what the pictures on this page show:

```bash
git clone https://github.com/BeyondShor/ShorSight.git && cd ShorSight/examples
shorsight scan demo-shop -o cbom.json
shorsight compliance cbom.json
```

![The same scan in the terminal, followed by the compliance check](https://raw.githubusercontent.com/BeyondShor/ShorSight/main/docs/images/cli.gif)

## What it does

| | |
|---|---|
| **Parses nine languages** | Python, JavaScript/TypeScript, Java, Go, PHP, Rust, C#, C and C++. Imports, types and call arguments are resolved, so *using* AES-256-GCM is told apart from mentioning it, and key sizes and curves come from the code. Twelve more languages are read as text, with a lower confidence grade. |
| **Reads what is around the code** | X.509 certificates, keystores, server, cloud and VPN configuration, shell scripts, network captures, and container images with the exact versions of their crypto libraries. |
| **Asks live services** | SSH and TLS endpoints, also behind STARTTLS (mail, LDAP, PostgreSQL), including the TLS 1.3 groups a server accepts. |
| **Knows post-quantum hybrids** | `X25519MLKEM768`, `SecP384r1MLKEM1024`, `mlkem768x25519-sha256` and others are one quantum-safe asset each. |
| **Rates every asset twice** | Classically (secure, weak, broken) and against a quantum computer (safe, unsafe), with CWE and, on request, CVE matching. |
| **Says what it could not read** | Every scan lists the files it parsed, read as text or skipped, so an empty result is not mistaken for a clean one. |

How the detection works and where its limits are: [docs/detection.md](https://github.com/BeyondShor/ShorSight/blob/main/docs/detection.md).

## Compliance, risk and maturity

![Compliance view: violations of BSI TR-02102 with the clause behind them, policy notes and the migration timeline](https://raw.githubusercontent.com/BeyondShor/ShorSight/main/docs/images/compliance.png)

- **Compliance** checks the inventory against **BSI TR-02102** (parts 1, 2 and 4, version 2026-01). Violations name their reason, key-size findings also the table of the guideline. A timeline shows until when each classical mechanism is recommended. The policy is a JSON file you can edit, and SARIF export brings the findings into code scanning.
- **Risk** combines Mosca's inequality with the risk matrix of BSI-Standard 200-3 and separates what is acute today from what a quantum computer will break.
- **Maturity** scores crypto agility with the [Crypto-Agility Maturity Model](https://camm.h-da.io) (CAMM). ShorSight fills in what the inventory proves and asks for the rest.

![Risk view: one matrix for quantum risk, one for acute risk](https://raw.githubusercontent.com/BeyondShor/ShorSight/main/docs/images/risk.png)

Details: [docs/governance.md](https://github.com/BeyondShor/ShorSight/blob/main/docs/governance.md). The sources behind every policy value: [docs/sources.md](https://github.com/BeyondShor/ShorSight/blob/main/docs/sources.md).

## Command-line usage

| Command | What it does |
|---|---|
| `scan` | build a CBOM from folders, git URLs, container images and captures |
| `netscan` | build a CBOM from **live** SSH/TLS endpoints (only systems you are authorized to test) |
| `compliance`, `risk`, `camm`, `govern` | run one analysis, or all three |
| `diff` | compare two CBOMs: what is gone, what is new, what got worse |
| `merge`, `validate`, `enrich`, `export` | combine, check, complete a CBOM, or write an `.xlsx` workbook |
| `policy init`, `policy update` | create the editable policy file, or bring it up to date |
| `serve` | start the local web app |

More targets, one inventory:

```bash
shorsight scan ./api ./web docker://nginx:1.27 capture.pcap -o cbom.json
shorsight netscan host.example.com:443 -o live.json
```

In a pipeline, exit code `1` means that the analysis ran and the answer is negative:

```bash
shorsight scan . -o cbom.json --no-summary
shorsight compliance cbom.json --sarif compliance.sarif
```

Every option, exit code and the interviews for risk and maturity: [docs/cli.md](https://github.com/BeyondShor/ShorSight/blob/main/docs/cli.md).

**What goes online:** a scan from the command line stays offline unless you ask for CVEs (`--assess`), a git URL, a registry image or `netscan`. The web app looks up CVEs with every scan and sends the names and versions of the detected libraries to OSV or NVD for that. Your code and the CBOM stay on your machine.

## Accuracy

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

## Extending it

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

## License

Apache-2.0. See [LICENSE](https://github.com/BeyondShor/ShorSight/blob/main/LICENSE).
