# Changelog

## 0.4.0 — 2026-12-22

A new web interface.

### Changed
- **New web interface**, in the design of beyond-shor.eu: light and dark mode (follows the system,
  can be switched), larger type, one colour for quantum-safe and one for broken or quantum-unsafe.
  Share bars replace the donut chart, plain words replace the emoji markers.
- Table rows, matrix cells and filters work with the keyboard; Escape closes the detail panel.
- The page embeds its two fonts (SIL OFL 1.1, see `inventory/static/FONTS.txt`), so a report is
  still one file that loads nothing from the network.
- Finding summaries reworded ("Broken with today's computers, replace immediately.").

### Fixed
- A missing shelf life or migration time is shown as a dash instead of "nully".

## 0.3.0 — 2026-12-05

Post-quantum readiness of live endpoints, and a policy re-read against the official BSI documents.

### Added
- **TLS 1.3 key-exchange group probe** (`network/tls_groups.py`): `netscan` asks every TLS
  endpoint which groups it accepts and which it prefers — `X25519MLKEM768`,
  `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, pure ML-KEM, the obsolete `X25519Kyber768Draft00`,
  and the classical ECDHE/FFDHE groups. Dependency-free: an empty `key_share` makes the server
  name the group in a HelloRetryRequest, so no key share is computed. Before, a TLS 1.3 server's
  key exchange was invisible (the cipher suite does not name it).
- **Hybrid key exchange as one asset**: TLS and SSH spellings (`X25519MLKEM768`,
  `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`,
  `sntrup761x25519-sha512`) resolve to a single quantum-safe algorithm with
  `crypto:hybridComponents`, instead of an "X25519, quantum-unsafe" finding.
- **STARTTLS** (`network/starttls.py`): SMTP/Submission (25/587), IMAP (143), POP3 (110), FTP (21),
  LDAP (389) and PostgreSQL (5432) are upgraded and then probed like any TLS port — version
  matrix, certificate, key-exchange groups. Detected by port, by nmap service name, or by the
  plaintext greeting on other ports; testssl.sh gets `--starttls`. A service without the upgrade
  is reported as cleartext (CWE-319).
- Packet captures read the TLS 1.3 `key_share` group (ServerHello and HelloRetryRequest);
  testssl.sh `FS_*` group/KEM results are ingested.
- Knowledge base: AES-GCM-SIV, AES-KW/KWP, KMAC128/256, GMAC, EC-KCDSA, EC-GDSA, DLIES, ECIES,
  brainpoolP320r1, FFDHE groups, FN-DSA-512/1024, HQC-128/192/256.
- Node.js TLS options (`minVersion`, `maxVersion`, `secureProtocol`, `ecdhCurve`, `ciphers`) and
  Python `ssl.PROTOCOL_*` / `ssl.TLSVersion.*` / pyOpenSSL method constants are read as
  protocol versions.
- `crypto:knowledgeBaseRevision` in every CBOM; `shorsight --version` prints the knowledge-base
  and policy revisions with their sources.
- Policy notes: non-blocking remarks with the compliance result (CLI, web app, workbook); a note
  is dropped when it is moot (the X25519MLKEM768 note when a BSI hybrid is offered as well).
- `scanner/tests/test_knowledge.py`, which guards data-only changes, and `docs/sources.md`.
- Release workflow: tests first, checks that the tag matches the version, publishes to PyPI and
  attaches the wheel and sdist to the GitHub release. Installation documented via PyPI.

### Changed
- **BSI TR-02102 policy** re-encoded from the official documents (TR-02102-1, -2, -4, version
  2026-01) with the table number behind every value: DSA ends 2029 (was 2035); RSA and the EC
  curves get 2035 when only used to sign, 2031 otherwise; TLS 1.2 ends 2031; all four brainpool
  curves; NIST curves as named in TR-02102-2/-4; SecP256r1MLKEM768 / SecP384r1MLKEM1024 as the
  hybrids the BSI intends to recommend (RFC 10024, August 2026); X25519MLKEM768 accepted with a
  note.
- Non-numeric parameter sets are now checked (FrodoKEM-640, SLH-DSA-…-128s and
  Classic-McEliece-348864 were not flagged before).

### Fixed
- `SSLv3`, `SSLv2`, `TLSv1` and `TLSv1.2/1.3` spellings resolved to the generic, unrated "TLS"
  entry (an alias clash), so e.g. `ssl.PROTOCOL_SSLv3` was not reported as broken.
- A bare curve name in a key-exchange context (`prime256v1` in a group list) no longer yields
  an ECDSA finding.
- On Python 3.10 (no `tomllib`), dependencies declared in `pyproject.toml` were skipped
  silently; `tomli` now fills in there.

## 0.2.0 — 2026-07-31

Container images as a fifth source class (installed crypto libraries with exact versions,
baked-in certificates and configuration), CBOM-Lens as a third cross-check oracle, PQC
parameter sets resolved instead of collapsed onto the family, WebCrypto key lengths.

## 0.1.0 — 2026-06-01

First public version: nine-language semantic detection, certificates, configs, keystores,
captures, live SSH/TLS endpoints, CycloneDX CBOM, compliance, Mosca risk and CAMM.
