# Installing ShorSight

ShorSight is a command-line tool (with an additional web interface) that builds a cryptography inventory and assesses post-quantum readiness. It is written in Python and runs on **Linux**, **Windows** and **macOS**.

This guide covers installation only. **How to *use* ShorSight is documented in [README.md](README.md#command-line-usage).**

---

## 1. Requirements

| Requirement | Details |
|---|---|
| **Python ≥ 3.10** | Check with `python3 --version` (Linux/macOS) or `python --version` (Windows). Download: <https://www.python.org/downloads/> |
| **Internet connection** | Needed once, during installation, to fetch the dependencies. ShorSight itself then runs offline. |

Everything below this line is optional. ShorSight works without it; each item only unlocks one specific source.

| Optional tool | Needed for | Installable with pip? |
|---|---|---|
| **git** | scanning a git URL directly (`shorsight scan https://…/repo.git`). Local folders and `.pcap` files do not need it. | no — system package |
| **nmap** | `netscan` across a **host range or subnet** (discovery + fan-out). A single `host:port` works without it. | no — system package |
| **testssl.sh** | `netscan`: exhaustive TLS cipher enumeration. Without it, ShorSight falls back to its built-in TLS probe. | no — system package |
| **ssh-audit** | `netscan`: authoritative SSH enumeration. | **yes** — included in `[all]` and `[endpoint]` |
| **docker / podman / skopeo** | scanning a container image from a registry (`shorsight scan docker://name:tag`). A locally exported archive (`oci-archive:/path.tar`) needs **none** of them. | no — system package |

ShorSight uses each of these **automatically as soon as it is on your `PATH`** — there is nothing to configure. The package databases inside a container image (apk/dpkg/rpm) are read by ShorSight itself; nothing extra is needed for those.

### Installing the optional system tools

**Linux (Debian/Ubuntu)**

```bash
sudo apt install git nmap testssl.sh
```

If `testssl.sh` is not in your distribution's repository, clone it and put it on your `PATH`:

```bash
git clone --depth 1 https://github.com/testssl/testssl.sh ~/.local/opt/testssl.sh
ln -s ~/.local/opt/testssl.sh/testssl.sh ~/.local/bin/testssl.sh
```

**macOS**

```bash
brew install git nmap testssl
```

**Windows**

- `git`: <https://git-scm.com/download/win>
- `nmap`: <https://nmap.org/download.html>
- `testssl.sh` needs a bash environment (WSL or Git Bash).
- `docker`: Docker Desktop is sufficient.

Without `nmap` and `testssl.sh`, `netscan` remains fully usable through the built-in probe — you lose subnet discovery and the exhaustive cipher list, nothing else.

---

## 2. Installation

ShorSight is published on PyPI as **`shorsight`**. The package is platform-independent: the same
release installs on Linux, Windows and macOS.

The `[all]` suffix installs every optional feature (all language parsers, certificate and keystore parsing, network captures, container-image support, schema validation). See [Which extras do I need?](#which-extras-do-i-need) if you want a narrower set.

### Option A — pipx (recommended)

pipx installs ShorSight into its own isolated environment and puts the `shorsight` command on your `PATH` system-wide, without touching your other Python packages.

**Linux / macOS**

```bash
sudo apt install pipx          # or: brew install pipx
pipx ensurepath                # then open a new terminal

pipx install "shorsight[all]"
```

**Windows (PowerShell)**

```powershell
python -m pip install --user pipx
python -m pipx ensurepath       # then open a new PowerShell

pipx install "shorsight[all]"
```

Update later with `pipx upgrade shorsight`.

### Option B — venv + pip

**Linux / macOS**

```bash
python3 -m venv shorsight-env
source shorsight-env/bin/activate
pip install "shorsight[all]"
```

**Windows (PowerShell)**

```powershell
python -m venv shorsight-env
.\shorsight-env\Scripts\Activate.ps1
pip install "shorsight[all]"
```

With Option B the environment must be **activated again in every new terminal session** before `shorsight` is available. Alternatively, call the executable by its full path:

`shorsight-env/bin/shorsight` (Windows: `shorsight-env\Scripts\shorsight.exe`).

### From a wheel file

Every release is attached to its [GitHub release](https://github.com/BeyondShor/ShorSight/releases)
as `shorsight-<version>-py3-none-any.whl`. Install that file the same way, pointing pip or pipx at
it:

```bash
pipx install './shorsight-0.5.0-py3-none-any.whl[all]'
```

### Installing without an internet connection

On a machine with internet access, download ShorSight and every dependency once:

```bash
pip download "shorsight[all]" -d ./wheels
```

Copy the `wheels/` folder across, then install from it:

```bash
pip install --no-index --find-links ./wheels "shorsight[all]"
```

The core without `[all]` has no third-party dependencies (on Python 3.10 only `tomli`, which
newer Pythons ship as `tomllib`), but then only the Python detector is available.

### Which extras do I need?

`[all]` is the right choice for almost everyone — it enables every language parser, certificate and keystore parsing, network captures, image support and schema validation. Install a narrower set only if you want a minimal footprint:

| Extra | Adds |
|---|---|
| *(none)* | the core: Python detector, CBOM, governance — no third-party dependencies (Python 3.10: `tomli`) |
| `[js]` | JavaScript / TypeScript |
| `[langs]` | Java, Go, C, C++, C#, Rust, PHP |
| `[certs]` | X.509 certificates and keystores |
| `[pcap]` | network captures |
| `[endpoint]` | live SSH/TLS scanning (`ssh-audit`) |
| `[image]` | zstd-compressed container-image layers |
| `[validate]` | CycloneDX schema validation |
| `[all]` | everything above |

### From source (for development)

From a checkout of the repository, an editable install picks up your changes without a reinstall:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'
```

`[dev]` adds the test and lint tooling on top of `[all]`. See [CONTRIBUTING.md](CONTRIBUTING.md) for the checks to run before opening a pull request.

---

## 3. Verifying the installation

```bash
shorsight --version
shorsight --help
```

`--help` lists the available commands:

```
scan, netscan, validate, export, merge, policy, compliance, risk, diff, camm, enrich, govern, serve
```

A quick end-to-end check — scan a folder, then validate what came out:

```bash
shorsight scan . -o cbom.json
shorsight validate cbom.json          # -> VALID: cbom.json conforms to CycloneDX 1.7
```

To confirm the web app works:

```bash
shorsight serve                       # then open http://127.0.0.1:8000, stop with Ctrl+C
```

**Next step: [README.md § Command-line usage](README.md#command-line-usage).**

---

## 4. Uninstalling

```bash
# Option A (pipx)
pipx uninstall shorsight

# Option B (venv): delete the shorsight-env folder
```

ShorSight caches CVE lookups under `~/.cache/shorsight/`; delete that folder to remove them.

---

## 5. Troubleshooting

**`shorsight: command not found` / not recognised**
With pipx, open a new terminal after `pipx ensurepath`. With a venv, check that the environment is activated — or call the executable by its full path (`shorsight-env/bin/shorsight`).

**`python` is not found on Windows**
Reinstall Python with *"Add Python to PATH"* ticked, or use the launcher: `py -m pip …`.

**Dependency download fails**
Check the internet connection. Behind a proxy, set the `HTTP_PROXY` / `HTTPS_PROXY` environment variables.

**Python version too old**
ShorSight requires Python 3.10 or newer. `python3 --version` tells you what you have.

**A language is not being detected**
The scan summary names the reason: files without an installed parser are listed under `NOT read`, for example `Go (needs shorsight[all]) 12`. The tree-sitter parsers come from the `[all]` / `[js]` / `[langs]` extras. Reinstall with the extra:

```bash
pipx install --force "shorsight[all]"
```

This is the usual cause when the same scan finds fewer languages on one machine than on another. Languages listed under `NOT read` without such a note (Zig or Haskell, for example) are not supported yet.

**`port 8000 is already in use`**
Another `shorsight serve` is still running. Stop it, or pick a different port:
`shorsight serve --port 8001`.

**`netscan` refuses to run**
It requires an explicit authorization acknowledgement. In a script or pipeline, pass `--yes`. A target range larger than a `/16` is refused unless forced.

**A scan seems to hang**
Large repositories take a while. The progress bar shows how many files have been read; if you piped the output somewhere, the bar is suppressed by design — run it in a terminal to watch it. `git clone` of a remote target is bounded by a 180-second timeout.
