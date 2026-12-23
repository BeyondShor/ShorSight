[← README](../README.md)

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

## Assessment (CVE / CWE)

CWE weaknesses are resolved offline (deterministic). `--assess` adds **version-precise** CVE matching across **eight ecosystems** — PyPI, npm, Maven, Go, crates.io, NuGet, Packagist and Conan (C/C++) — so a Java, Go, Rust, C# or PHP library is matched just like a Python one. Exact + transitive versions come from **lockfiles** (`poetry.lock`, `package-lock.json`, `yarn.lock`, `go.sum`, `Cargo.lock`, `packages.lock.json`,
`composer.lock`, `conan.lock`), ranges from manifests (`pyproject.toml`, `package.json`, `go.mod`, `pom.xml`, `*.csproj`, `composer.json`); each dependency is marked **direct vs transitive**. A version is queried against **OSV.dev** only when it's *exact*, so the verdict is honest:

- *exact version + CVEs* → **affected** at that version,
- *exact version + none* → **not affected** (pinned and clean),
- *unpinned (range only)* → **unknown** — no misleading match on a lower bound.

Surfaced in the CBOM as `crypto:dependencyScope` / `crypto:versionPrecision` / `crypto:cveStatus`, a spec-conformant `purl` and a CycloneDX `analysis.state`. CVEs are advisory — kept separate from the policy verdict.

**C/C++ crypto** (OpenSSL, libsodium, mbedTLS, wolfSSL, Botan, Crypto++) ships via **Conan** or **vcpkg** — and, when vendored, states its version in its own header (`opensslv.h`, `version.h`, `build_info.h`, `gcrypt.h`), which counts as exact because it is the version actually compiled in. OSV has no Conan ecosystem, so those libraries route to the CPE-based **NVD** backend automatically, even under the default `--cve-source osv`. Language *runtimes* (JCA/JSSE, the Go stdlib, `System.Security.Cryptography`, `hashlib`, Node's `crypto`) are deliberately not mapped to a package: they are not a versioned project dependency, and an unversioned query would pin every JDK/Go CVE ever filed onto a single hash function.


---

## Output: CycloneDX CBOM

Every run produces a **CycloneDX 1.7 Cryptography Bill of Materials** — cryptographic-asset and protocol components with quantum/classical status, key parameters, occurrences, provenance, libraries and CVEs — validated against the bundled official schema. It adopts the **1.7 cryptography registry**: algorithms carry the standardized `algorithmFamily` and `ellipticCurve` identifiers, and certificates reference their key/signature algorithms via `relatedCryptographicAssets` (the deprecated 1.6 fields are gone) — emitted only on an exact registry match, never invented. A hybrid carries its parts in
`crypto:hybridComponents`, and the document records the **knowledge-base revision** that rated
it (`crypto:knowledgeBaseRevision`), so two CBOMs from the same tool version stay comparable
after a data-only update. The CBOM is the interface: it feeds the assessment, the governance and the UI, and interchanges with other CycloneDX tooling.
