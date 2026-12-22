"""Acquire scan input: a local directory/file, a remote git repository, or a container image.

Git cloning shells out to the system `git` (shallow clone) so we keep the core
dependency-free; the GitHub-link convenience the project calls for is just a URL
passed to `scan`. A container image (``docker://…``, see :mod:`shorsight.images`) is
flattened into a temporary directory, after which it is scanned like any other tree —
one acquisition step, then the same pipeline.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:                  # annotation only: no runtime dependency
    from typing_extensions import Self

from .images import image_display_name, is_image_ref, materialize

_GIT_URL = re.compile(r"^(https?://|git@|ssh://).+", re.IGNORECASE)
CLONE_TIMEOUT = 180  # seconds; bound a hanging/huge clone

# directories that never contain first-party source worth scanning
_SKIP_DIRS = {
    ".git", "node_modules", "venv", ".venv", "env", "__pycache__",
    ".tox", "site-packages", "dist", "build", ".mypy_cache", ".pytest_cache",
    # generated output of JS/TS toolchains. These hold *bundled* third-party code — a
    # minified React runtime in a Playwright report is enough to report a PBKDF2 that
    # appears nowhere in the project — so scanning them yields findings that are real
    # strings but false statements about the codebase.
    ".next", ".nuxt", ".svelte-kit", ".turbo", ".angular", ".parcel-cache",
    "coverage", "playwright-report", "test-results", "storybook-static",
}
# directories that hold tests or their data
_TEST_DIRS = {"test", "tests", "__tests__", "__test__", "e2e", "testdata", "fixtures"}
# split a name into word tokens (handles snake_case, kebab, camelCase, digits)
_TOKENS = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")


def is_test_file(name: str) -> bool:
    """True for test files: ``*.test.*`` / ``*.spec.*`` or a ``test``/``tests`` token."""
    low = name.lower()
    if ".test." in low or ".spec." in low or low.endswith("_spec.rb"):
        return True
    stem = name.rsplit(".", 1)[0] if "." in name else name
    return any(t.lower() in ("test", "tests") for t in _TOKENS.findall(stem))


def is_git_url(target: str) -> bool:
    t = target.strip()
    return bool(_GIT_URL.match(t)) or t.endswith(".git") or "github.com/" in t


def _git(args: list[str], cwd: str) -> str | None:
    """Run `git -C cwd <args>`; return stripped stdout, or None on any failure."""
    try:
        p = subprocess.run(["git", "-C", cwd, *args],
                           capture_output=True, check=False, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None
    return p.stdout.strip() if p.returncode == 0 else None


def remote_to_web(url: str | None) -> tuple[str | None, str | None]:
    """Map a git remote/clone URL to a (web_base, host_kind) for building file links.

    Handles https/ssh/git and scp-like `git@host:owner/repo.git`; strips `.git`.
    host_kind is one of github/gitlab/bitbucket/gitea/other (drives the blob path)."""
    if not url:
        return None, None
    u = url.strip()
    m = re.match(r"^(?:ssh://)?git@([^:/]+)[:/](.+?)(?:\.git)?/?$", u)        # scp-like
    if not m:
        m = re.match(r"^(?:https?|ssh|git)://(?:[^@/]+@)?([^/:]+)(?::\d+)?/(.+?)(?:\.git)?/?$", u)
    if not m:
        return None, None
    host, path = m.group(1).lower(), m.group(2)
    if path.count("/") < 1:                  # need at least owner/repo
        return None, None
    web = f"https://{host}/{path}"
    if "github" in host:
        kind = "github"
    elif "gitlab" in host:
        kind = "gitlab"
    elif "bitbucket" in host:
        kind = "bitbucket"
    elif any(h in host for h in ("gitea", "codeberg", "forgejo")):
        kind = "gitea"
    else:
        kind = "other"
    return web, kind


def _local_provenance(path: str) -> tuple[str | None, str | None, str | None, str]:
    """For a local path in a git work tree, return (web_url, host, commit, path_prefix)."""
    if _git(["rev-parse", "--is-inside-work-tree"], path) != "true":
        return None, None, None, ""
    commit = _git(["rev-parse", "HEAD"], path)
    prefix = _git(["rev-parse", "--show-prefix"], path) or ""
    remote = (_git(["remote", "get-url", "origin"], path)
              or _git(["remote", "get-url", "upstream"], path))
    web, host = remote_to_web(remote)
    return web, host, commit, prefix



@dataclass
class Target:
    """A resolved scan target rooted at a local path on disk."""

    root: str
    display_name: str
    _tmpdir: str | None = None
    web_url: str | None = None      # public repo base, e.g. https://github.com/o/r
    host: str | None = None         # github | gitlab | bitbucket | gitea | other
    commit: str | None = None       # pinned ref for stable deep links
    path_prefix: str = ""              # repo-root -> scan-root prefix (subdir scans)
    kind: str = "local"                # local | repository | image
    digest: str = ""                   # container-image id, for provenance
    notes: list = field(default_factory=list)   # acquisition warnings, surfaced as errors

    def cleanup(self) -> None:
        if self._tmpdir and os.path.isdir(self._tmpdir):
            shutil.rmtree(self._tmpdir, ignore_errors=True)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc) -> None:
        self.cleanup()


def resolve_target(target: str) -> Target:
    """Return a `Target` whose `root` is a local path (cloning/unpacking if necessary)."""
    if is_image_ref(target):
        tmp = tempfile.mkdtemp(prefix="shorsight-image-")
        try:
            info = materialize(target, tmp)
        except Exception:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
        return Target(root=info.root, display_name=image_display_name(target), _tmpdir=tmp,
                      kind="image", digest=info.digest, notes=list(info.notes))

    if is_git_url(target):
        tmp = tempfile.mkdtemp(prefix="shorsight-")
        url = target if target.startswith(("http", "git@", "ssh")) else f"https://{target}"
        try:
            subprocess.run(
                ["git", "clone", "--depth", "1", url, tmp],
                check=True, capture_output=True, text=True, timeout=CLONE_TIMEOUT,
            )
        except subprocess.TimeoutExpired as e:
            shutil.rmtree(tmp, ignore_errors=True)
            raise RuntimeError(
                f"git clone timed out after {CLONE_TIMEOUT}s: {url}") from e
        except subprocess.CalledProcessError as e:
            shutil.rmtree(tmp, ignore_errors=True)
            raise RuntimeError(f"git clone failed: {e.stderr.strip()}") from e
        name = re.sub(r"\.git$", "", url.rstrip("/").split("/")[-1]) or "repository"
        web, host = remote_to_web(url)
        commit = _git(["rev-parse", "HEAD"], tmp) if web else None
        return Target(root=tmp, display_name=name, _tmpdir=tmp, kind="repository",
                      web_url=web, host=host, commit=commit, path_prefix="")

    if not os.path.exists(target):
        raise FileNotFoundError(f"No such path: {target}")
    name = os.path.basename(os.path.abspath(target.rstrip("/"))) or target
    # a local checkout of an open-source repo: deep-link occurrences to the web host
    web, host, commit, prefix = _local_provenance(target if os.path.isdir(target)
                                                  else os.path.dirname(os.path.abspath(target)))
    return Target(root=target, display_name=name,
                  web_url=web, host=host, commit=commit, path_prefix=prefix)


def iter_source_files(root: str, extensions: set[str] = frozenset(),
                      matches: Callable[[str], bool] | None = None) -> Iterator[tuple[str, str]]:
    """Yield (relative_path, absolute_path) for files matching `extensions` or for whose
    basename `matches` is true (config files such as `sshd_config` have no extension)."""

    def _match(fn: str) -> bool:
        return os.path.splitext(fn)[1] in extensions or bool(matches and matches(fn))

    if os.path.isfile(root):
        if _match(os.path.basename(root)):
            yield os.path.basename(root), root
        return

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in _SKIP_DIRS and d.lower() not in _TEST_DIRS
                       and not d.endswith("Test")]        # Gradle: commonTest, androidTest
        for fn in filenames:
            if _match(fn) and not is_test_file(fn):
                abspath = os.path.join(dirpath, fn)
                # POSIX-style relative paths so occurrence locations are portable and
                # build correct web/blob deep links on Windows too (where os.sep is '\').
                relpath = os.path.relpath(abspath, root).replace(os.sep, "/")
                yield relpath, abspath
