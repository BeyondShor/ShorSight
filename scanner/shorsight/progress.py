"""Progress reporting for long scans — a terminal bar that fills as files are read.

A repository scan can take a while (a 750-file checkout is ~15s, a large monorepo
considerably more) and, until it finishes, prints nothing at all. This module gives the
scan a *determinate* progress bar: the file list is known before parsing starts, so the
bar reports real work done ("read 412 of 758 files"), not an animation.

Two rules keep it out of the way:

* it renders to **stderr**, never stdout, so `shorsight scan … > cbom.json` stays clean;
* it renders **only on a TTY**. Redirected into a file or a CI log, `\\r` would smear one
  line into thousands, so there the bar is silently replaced by nothing.

The scanner takes a reporter (or ``None``) and calls it through a tiny protocol — ``target``,
``stage``, ``start``, ``advance``, ``done`` — so the library layer never imports terminal
code. :class:`Progress` implements that protocol by painting a terminal bar for the CLI;
:class:`WebProgress` implements it by recording the same numbers for the web app to poll.
Passing nothing keeps a scan silent, which is what the tests rely on.
"""
from __future__ import annotations

import os
import shutil
import sys
import threading
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:                  # annotation only: no runtime dependency
    from typing_extensions import Self

BAR_WIDTH = 28          # characters of bar, excluding the brackets
_MIN_REDRAW = 0.05      # seconds between repaints; a fast scan must not stall on I/O



class Progress:
    """A single-line, self-erasing progress bar on stderr.

    Lifecycle per target: :meth:`stage` announces an indeterminate step (cloning,
    exporting an image), :meth:`start` opens a determinate phase of `total` items,
    :meth:`advance` moves it, and :meth:`done` closes the target with a summary line
    that stays on screen. Every method is a no-op when the bar is disabled.
    """

    def __init__(self, stream=None, enabled: bool | None = None):
        self.stream = stream or sys.stderr
        self.enabled = _should_render(self.stream) if enabled is None else enabled
        self.prefix = ""        # e.g. "[2/5] " when several targets are scanned
        self._label = ""        # which target is being scanned
        self._phase = ""        # which phase within it ("source files", "certificates …")
        self._total = 0
        self._current = 0
        self._painted = 0       # width of the line currently on screen, for erasing
        self._last_paint = 0.0

    # -- lifecycle ---------------------------------------------------------------

    def target(self, label: str) -> None:
        """Begin a new target (repo / image / capture); resets the counters."""
        self._label = label
        self._phase = ""
        self._total = self._current = 0

    def stage(self, text: str) -> None:
        """Show an indeterminate step, e.g. ``cloning…`` — no bar, just a status line."""
        if not self.enabled:
            return
        head = self._head()
        self._paint(f"{head}{text}" if head else text)

    def start(self, phase: str, total: int) -> None:
        """Open a determinate phase of `total` items and paint the empty bar."""
        self._phase, self._total, self._current = phase, max(total, 0), 0
        if self.enabled and self._total:
            self._render(force=True)

    def advance(self, n: int = 1) -> None:
        """Count `n` more items done and repaint (rate-limited)."""
        self._current += n
        if self.enabled and self._total:
            self._render()

    def done(self, summary: str = "") -> None:
        """Close the current target: erase the bar, optionally leave `summary` behind."""
        if not self.enabled:
            return
        self._erase()
        if summary:
            print(summary, file=self.stream, flush=True)

    def close(self) -> None:
        """Erase whatever is on screen. Safe to call more than once."""
        if self.enabled:
            self._erase()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- painting ----------------------------------------------------------------

    def _render(self, force: bool = False) -> None:
        now = time.monotonic()
        # always paint the final item, so the bar visibly reaches 100% before it clears
        if not force and self._current < self._total and now - self._last_paint < _MIN_REDRAW:
            return
        self._last_paint = now
        frac = min(self._current / self._total, 1.0) if self._total else 0.0
        filled = round(frac * BAR_WIDTH)
        bar = "█" * filled + "·" * (BAR_WIDTH - filled)
        self._paint(f"{self._head()}[{bar}] {frac * 100:5.1f}%  "
                    f"{self._current}/{self._total} {self._phase}")

    def _head(self) -> str:
        """The `[2/5] repo: ` prefix a line carries, empty when neither part is set."""
        if self._label:
            return f"{self.prefix}{self._label}: "
        return self.prefix

    def _paint(self, line: str) -> None:
        """Write `line` over the previous one, truncated to the terminal width."""
        width = _terminal_width(self.stream)
        if len(line) > width - 1:
            line = line[:max(width - 2, 0)] + "…"
        pad = max(self._painted - len(line), 0)
        self.stream.write("\r" + line + " " * pad)
        self.stream.flush()
        self._painted = len(line)

    def _erase(self) -> None:
        if self._painted:
            self.stream.write("\r" + " " * self._painted + "\r")
            self.stream.flush()
            self._painted = 0


class WebProgress:
    """The same reporter protocol, recording state for a client to poll.

    The web app cannot be handed a terminal bar, but it wants the same numbers. This
    collects them instead of painting: the scan thread writes, the polling request reads,
    so every access is under a lock. :meth:`snapshot` is what goes over the wire.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._label = ""
        self._stage = "starting…"
        self._phase = "files"
        self._current = 0
        self._total = 0
        self._finished = False

    prefix = ""     # the web app scans one target at a time; nothing to number

    def target(self, label: str) -> None:
        with self._lock:
            self._label = label
            self._current = self._total = 0

    def stage(self, text: str) -> None:
        with self._lock:
            self._stage = text
            # an indeterminate step: no bar, just the text. Both counters go, or the
            # snapshot would report a leftover count against a zero total ("1050/0").
            self._total = self._current = 0

    def start(self, phase: str, total: int) -> None:
        with self._lock:
            self._phase, self._total, self._current = phase, max(total, 0), 0
            self._stage = f"reading {total} {phase}"

    def advance(self, n: int = 1) -> None:
        with self._lock:
            self._current += n

    def done(self, summary: str = "") -> None:
        with self._lock:
            self._finished = True
            if summary:
                self._stage = summary

    def finish(self) -> None:
        """Mark the whole scan complete — the poller stops once it sees this."""
        with self._lock:
            self._finished = True

    def snapshot(self) -> dict:
        """A JSON-serialisable view of where the scan currently is."""
        with self._lock:
            total, current = self._total, min(self._current, self._total or self._current)
            return {"label": self._label, "stage": self._stage, "phase": self._phase,
                    "current": current, "total": total, "done": self._finished,
                    "percent": round(current / total * 100, 1) if total else None}


def _should_render(stream) -> bool:
    """Render only on an interactive terminal, and never when NO_COLOR-style opt-outs
    or a CI environment say otherwise."""
    if os.environ.get("SHORSIGHT_NO_PROGRESS"):
        return False
    if os.environ.get("CI"):
        return False
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False


def _terminal_width(stream, default: int = 80) -> int:
    try:
        return shutil.get_terminal_size((default, 24)).columns
    except (OSError, ValueError):
        return default
