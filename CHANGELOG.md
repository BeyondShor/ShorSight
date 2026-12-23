# Changelog

## Unreleased

### Fixed
- **AES in ECB mode is no longer reported as plain AES.** The scanner named the mode only for Java and
  for `aes-128-ecb`; code such as `modes.ECB()` or `AES.MODE_ECB` in Python, `EVP_aes_256_ecb` in C,
  `CipherMode.ECB` in C#, `mode.ECB` in crypto-js and `ecb::Encryptor` in Rust passed the BSI check as
  allowed. Please rescan if your code uses AES in one of these languages. An unknown key size is
  now reported as `AES-ECB`, no longer as `AES-128-ECB`.
- **Go: `crypto/mlkem`, `crypto/mldsa` and `tls.Config`** are read (protocol versions, key-exchange
  groups, cipher suites). Until now only the import of `crypto/tls` showed up.
- **CBOMs of Go projects that import `crypto/tls` are schema-valid again.** The bare `TLS` of the import
  was written as an algorithm with the primitive `protocol`, which CycloneDX does not know, and
  appeared as a policy violation of its own. It is a protocol asset now.
- **PHP: algorithm names in double quotes** (`hash("md5", $x)`) are found, not only in single quotes.

### Changed
- **P-256 is rated classically `weak`** (`EC-P256`, `ECDSA-P256`, `ECDH-P256`) as a precaution, after
  Chrome and Edge announced that they will stop accepting CA keys on P-256 from 2027-03-15. No attack
  is public and no agency has named the affected algorithm. The risk analysis therefore lists P-256
  as acute. Other 256-bit curves and the hybrid group SecP256r1MLKEM768 keep their rating.
- The note on X25519MLKEM768 suggests only SecP384r1MLKEM1024 for strict BSI conformity. Systems that
  already offer SecP256r1MLKEM768 still get no note.

## 0.5.0 — 2026-12-23

A deeper scanner and a risk analysis that explains its dates. No new dependencies.

### Added
- **Coverage report**: every scan states which files were parsed, which were only read as text and
  which were not read (`crypto:coverage`; scan summary, web app, workbook).
- **Twelve more languages read as text** (Kotlin, Scala, Groovy, Swift, Objective-C, Dart, Ruby,
  Elixir, Perl, PowerShell, Visual Basic, SQL), always with the grade `name-only`.
- **Settings** of Spring, Traefik, Kubernetes ingress, cert-manager, Terraform (keys, KMS, AWS TLS
  policies), Postfix, IPsec, OpenVPN, WireGuard, Caddy and `java.security`, Apache's
  `all -SSLv3` and OpenSSL grades such as `HIGH`.
- **Commands** in shell scripts, Dockerfiles, Makefiles and CI files: `openssl`, `ssh-keygen`,
  `keytool`, `gpg`, `curl` and the checksum tools.
- **Constants**: key sizes and algorithm names behind a constant are resolved in Python, C/C++, Go,
  Java, C#, JavaScript and Rust.
- **`shorsight diff`** compares two CBOMs; `--fail-on-new` makes it a CI check.
- Risk: tipping year, a late case for the CRQC year (`crqcYearLate`, 2040), certificate lifetime,
  exposure (network before code) and progress by migration status.
- `crypto:usage` records per source whether an RSA or EC key signs or encrypts, taken from
  certificate key usage, cipher suites, SSH names and calls.

### Changed
- **The risk matrix is the one of BSI-Standard 200-3** (figure 3). Some cells were rated differently
  before, so categories can change without a change in your system.
- **One deadline**: the earlier of Mosca's date, which now takes the shelf life into account, and the
  last year the policy recommends the algorithm. Risk and compliance no longer contradict each other.
- A **CVE counts for the library**, which becomes a risk object of its own, and no longer for every
  algorithm the library contains. VEX verdicts such as `not_affected` are respected.
- `hybrid` and `not-applicable` lower the quantum risk; `pqc-only` is reported as a conflict while
  the scan still finds the algorithm.
- Folders named `testdata` and `fixtures`, Gradle test source sets and `*_spec.rb` count as tests.

### Fixed
- An RSA key that only signs was treated as an encryption key ("harvest now, decrypt later").
- Sentences and comparisons in Go, Java, C, C++ and C# were reported as use.
- `hashlib.md5(…, usedforsecurity=False)` was rated as a security risk.
- Very long string literals, as in generated Go code, could keep a scan busy for minutes.
- RSA key transport in suites such as `AES128-SHA`, whose name does not mention RSA, was missed.
- Merging CBOMs lost the key use of the second one and changed the documents passed in.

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
