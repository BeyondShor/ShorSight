# Security Policy

## Reporting a vulnerability

Please report security vulnerabilities **privately** rather than opening a public issue.
Use GitHub's private advisory form:

<https://github.com/BeyondShor/ShorSight/security/advisories/new>

We will acknowledge your report, investigate, and coordinate a fix and a disclosure
timeline with you.

A useful report names the affected version (`shorsight --version`), the command that
triggers the problem, and the smallest input that reproduces it.

## Scope

ShorSight is an analysis tool that reads untrusted input and, in one mode, reaches out onto
the network. The areas of particular interest are:

- **Parsing untrusted input** — source files, certificates, keystores, configuration files,
  `.pcap` captures, CBOM imports and container images — where a crafted input leads to a
  crash, resource exhaustion, path traversal outside the extraction directory, or code
  execution.
- **Container-image handling** — image layers are extracted to a temporary directory. Any
  way an image can write outside it, or otherwise escape the extraction, is in scope. Note
  that ShorSight deliberately **never executes anything from the image**; it only reads
  files.
- **The local inventory server** (`shorsight serve`), which is **localhost-only and
  unauthenticated by design** — report anything that lets it be reached or abused from
  beyond the local machine, including cross-origin request handling and any path that lets
  a loaded document read or write files outside the intended scope.
- **The active endpoint scan** (`shorsight netscan`), which is gated behind an explicit
  authorization acknowledgement and a blast-radius limit — report any way to bypass either.

## Out of scope

- The fact that `shorsight serve` is unauthenticated. It binds to `127.0.0.1` and is
  documented as a local developer tool, not a shared service.
- The fact that `netscan` performs active scanning. That is its purpose; it is gated behind
  an explicit acknowledgement, and using it against systems you are not authorized to test
  is the operator's responsibility.
- Findings in third-party dependencies that do not affect ShorSight as it uses them —
  report those upstream.

## Supported versions

ShorSight is pre-1.0 (`0.x`). Security fixes land on the latest released minor; there are
no backports to earlier `0.x` minors.
