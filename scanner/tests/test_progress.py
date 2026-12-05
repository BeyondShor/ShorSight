"""The scan progress bar: what it renders, when it stays silent, and that the counts
it reports are the real file count rather than an animation."""
import io
import os

from shorsight.progress import BAR_WIDTH, Progress
from shorsight.scanner import scan_target, scan_targets


class _Tty(io.StringIO):
    """A StringIO that claims to be a terminal, so the bar renders into it."""

    def isatty(self) -> bool:
        return True


def _bar(**kw) -> tuple[Progress, _Tty]:
    stream = _Tty()
    return Progress(stream=stream, enabled=True, **kw), stream


# -- rendering ---------------------------------------------------------------------

def test_bar_fills_from_zero_to_full():
    p, out = _bar()
    p.target("repo")
    p.start("files", 4)
    for _ in range(4):
        p.advance()
    frames = [f for f in out.getvalue().split("\r") if f.strip()]
    assert "0/4 files" in frames[0]
    assert "0.0%" in frames[0]
    assert "100.0%" in frames[-1] and "4/4 files" in frames[-1]
    # the full bar is solid, the empty one has no filled cell at all
    assert "█" * BAR_WIDTH in frames[-1]
    assert "█" not in frames[0]


def test_percentage_tracks_the_fraction_done(monkeypatch):
    monkeypatch.setattr("shorsight.progress._MIN_REDRAW", 0)
    p, out = _bar()
    p.start("files", 200)
    p.advance(50)
    assert "25.0%" in out.getvalue()
    assert "50/200 files" in out.getvalue()


def test_repaints_are_rate_limited():
    """A 10k-file scan must not spend its time writing escape codes: intermediate
    frames inside the redraw window are dropped, and only the last one is kept."""
    p, out = _bar()
    p.start("files", 10_000)
    for _ in range(500):
        p.advance()
    frames = [f for f in out.getvalue().split("\r") if f.strip()]
    assert len(frames) < 20, f"repainted {len(frames)} times for 500 advances"


def test_the_final_frame_is_always_painted():
    """Reaching the total bypasses the rate limit, so the bar visibly hits 100%."""
    p, out = _bar()
    p.start("files", 300)
    for _ in range(300):
        p.advance()
    assert "100.0%" in out.getvalue().split("\r")[-1]


def test_advance_past_total_clamps_at_100_percent():
    """A miscount must never render a >100% bar or a bar wider than its brackets."""
    p, out = _bar()
    p.start("files", 2)
    p.advance(99)
    frame = out.getvalue().split("\r")[-1]
    assert "100.0%" in frame
    assert frame.count("█") == BAR_WIDTH


def test_zero_total_renders_no_bar():
    """An empty target must not divide by zero — it simply shows nothing."""
    p, out = _bar()
    p.start("files", 0)
    p.advance()
    assert out.getvalue() == ""


def test_target_prefix_and_label_appear():
    p, out = _bar()
    p.prefix = "[2/3] "
    p.target("service")
    p.start("files", 1)
    assert "[2/3] service: " in out.getvalue()


def test_line_is_truncated_to_the_terminal_width(monkeypatch):
    monkeypatch.setattr("shorsight.progress._terminal_width", lambda *a, **k: 30)
    p, out = _bar()
    p.target("a-very-long-repository-name-that-will-not-fit")
    p.start("files", 10)
    for frame in out.getvalue().split("\r"):
        assert len(frame) <= 30


def test_done_erases_the_bar_and_keeps_the_summary():
    p, out = _bar()
    p.target("repo")
    p.start("files", 1)
    p.advance()
    p.done("scanned repo: 1 file(s)")
    text = out.getvalue()
    assert text.endswith("scanned repo: 1 file(s)\n")
    # the bar was wiped with spaces before the summary was written
    assert "█" in text and "\r" in text


def test_close_is_idempotent():
    p, out = _bar()
    p.start("files", 1)
    p.advance()
    p.close()
    before = out.getvalue()
    p.close()
    assert out.getvalue() == before


# -- when it must stay quiet -------------------------------------------------------

def test_disabled_bar_writes_nothing():
    stream = _Tty()
    p = Progress(stream=stream, enabled=False)
    p.target("repo")
    p.start("files", 10)
    p.advance(5)
    p.done("summary")
    assert stream.getvalue() == ""


def test_not_rendered_when_output_is_redirected(monkeypatch):
    """Piped into a file, `\\r` would smear one line into thousands — so: no bar."""
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("SHORSIGHT_NO_PROGRESS", raising=False)
    assert Progress(stream=io.StringIO()).enabled is False


def test_env_opt_outs_disable_it(monkeypatch):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setenv("SHORSIGHT_NO_PROGRESS", "1")
    assert Progress(stream=_Tty()).enabled is False

    monkeypatch.delenv("SHORSIGHT_NO_PROGRESS")
    monkeypatch.setenv("CI", "true")
    assert Progress(stream=_Tty()).enabled is False

    monkeypatch.delenv("CI")
    assert Progress(stream=_Tty()).enabled is True


# -- integration with the scanner --------------------------------------------------

def _project(tmp_path):
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (tmp_path / "b.py").write_text("import hashlib\nhashlib.sha256(b'x')\n")
    (tmp_path / "sshd_config").write_text("Ciphers 3des-cbc\n")
    return tmp_path


def test_scan_reports_the_real_file_count(tmp_path):
    """The denominator must be the files actually walked, not a guess."""
    calls = []

    class Recorder:
        prefix = ""

        def target(self, label): calls.append(("target", label))
        def stage(self, text): calls.append(("stage", text))
        def start(self, phase, total): calls.append(("start", phase, total))
        def advance(self, n=1): calls.append(("advance", n))
        def done(self, summary=""): calls.append(("done", summary))

    root = _project(tmp_path)
    rec = Recorder()
    scan_target(str(root), progress=rec)

    starts = [c for c in calls if c[0] == "start"]
    assert len(starts) == 1
    total = starts[0][2]
    assert total == sum(n for c, n in ((c[0], c[1]) for c in calls) if c == "advance")
    # 2 python files + the sshd_config artifact
    assert total == 3


def test_scan_without_progress_still_works(tmp_path):
    """The default (no reporter) path must be untouched — this is what the web app uses."""
    result = scan_target(str(_project(tmp_path)))
    assert result.files_scanned == 3
    assert any(f.algorithm and f.algorithm.canonical == "MD5" for f in result.findings)


def test_multi_target_scan_numbers_each_target(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    for d in (a, b):
        os.makedirs(d)
        (d / "x.py").write_text("import hashlib\nhashlib.md5(b'x')\n")

    p, out = _bar()
    scan_targets([str(a), str(b)], progress=p)
    text = out.getvalue()
    assert "[1/2] a: " in text
    assert "[2/2] b: " in text
    # each finished target leaves a summary line behind
    assert text.count("scanned ") == 2


def test_single_target_scan_leaves_no_summary_line(tmp_path):
    """One target: the caller's own 'wrote CBOM -> …' line already reports the count."""
    p, out = _bar()
    scan_targets([str(_project(tmp_path))], progress=p)
    assert "scanned " not in out.getvalue()
