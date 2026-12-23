[← README](../README.md)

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
value cites the table or section of its source ([docs/sources.md](sources.md)), and
`scanner/tests/test_knowledge.py` guards the data's consistency.


---

## The web app & workbook

`shorsight serve` runs a local, dependency-free web app: load a CBOM (drag & drop), upload a `.pcap`, scan a path/GitHub URL/**container image** (`docker://name:tag`), or run a **live network scan** straight from the browser — all reachable right from the start screen, nothing has to be loaded first. It shows quantum-readiness and classical-strength charts, a filterable/sortable algorithm table, a click-through detail panel (rationale, CWEs, every `file:line` — **deep-linked to the exact line on GitHub/GitLab** for open-source repos), libraries with CVE status, network sinks, what the scan could not read, and the governance tabs with a live `governance.json` editor. Every load/scan is merged into the inventory (multi-source) and scans always look up CVEs.

A browser scan shows **the same progress the CLI does**: a strip under the header reports the stage it is in and, while files are being read, fills against the real file count (`525 / 1050 files · 50.0%`). Steps with nothing to measure — cloning a repository, exporting an image, looking up CVEs — say so and animate instead of inventing a percentage. The page polls `/api/scan-progress` on a second connection, so the scan response itself is unchanged.

`shorsight export` (or the one-click **Workbook (xlsx)** button) writes the multi-sheet `.xlsx` workbook described above.

