"""CLI behaviour: a mistyped path or a busy port must read as a message, not a traceback.

Every command here is driven through `main()` exactly as the console script does, so the
argument parsing, the exit code and the stderr text are all covered by the assertion."""
import json

import pytest
from shorsight.cli import main


@pytest.fixture
def cbom(tmp_path):
    """A real CBOM on disk, produced by the CLI itself."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    out = tmp_path / "cbom.json"
    assert main(["scan", str(src), "-o", str(out), "--no-summary", "--no-progress"]) == 0
    return out


# --------------------------------------------------------------------------- #
# a bad --config is a message, not a stack trace
# --------------------------------------------------------------------------- #
CONFIG_COMMANDS = ["compliance", "risk", "camm", "govern"]


@pytest.mark.parametrize("cmd", CONFIG_COMMANDS)
def test_missing_config_is_reported_cleanly(cmd, cbom, tmp_path, capsys):
    rc = main([cmd, str(cbom), "--config", str(tmp_path / "nope.json")])
    err = capsys.readouterr().err
    assert rc == 2
    assert err.startswith("error: cannot read config")
    assert "Traceback" not in err
    # the message points at the command that creates one
    assert "shorsight policy init" in err


@pytest.mark.parametrize("cmd", CONFIG_COMMANDS)
def test_malformed_config_is_reported_cleanly(cmd, cbom, tmp_path, capsys):
    bad = tmp_path / "governance.json"
    bad.write_text("{ not json")
    rc = main([cmd, str(cbom), "--config", str(bad)])
    err = capsys.readouterr().err
    assert rc == 2 and "not valid JSON" in err and "Traceback" not in err


def test_scan_with_missing_config_is_reported_cleanly(tmp_path, capsys):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("import hashlib\n")
    rc = main(["scan", str(src), "--config", str(tmp_path / "nope.json"),
               "--no-summary", "--no-progress", "-o", str(tmp_path / "o.json")])
    assert rc == 2 and "cannot read config" in capsys.readouterr().err


def test_export_with_missing_config_is_reported_cleanly(cbom, tmp_path, capsys):
    rc = main(["export", str(cbom), "--config", str(tmp_path / "nope.json"),
               "-o", str(tmp_path / "o.xlsx")])
    assert rc == 2 and "cannot read config" in capsys.readouterr().err


# --------------------------------------------------------------------------- #
# an unwritable output path is a message, not a stack trace
# --------------------------------------------------------------------------- #
def test_scan_to_unwritable_path(tmp_path, capsys):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("import hashlib\n")
    rc = main(["scan", str(src), "-o", str(tmp_path / "no" / "such" / "dir" / "c.json"),
               "--no-summary", "--no-progress"])
    err = capsys.readouterr().err
    assert rc == 2 and "cannot write CBOM" in err and "Traceback" not in err


def test_export_to_unwritable_path(cbom, tmp_path, capsys):
    rc = main(["export", str(cbom), "-o", str(tmp_path / "no" / "wb.xlsx")])
    assert rc == 2 and "cannot write workbook" in capsys.readouterr().err


def test_sarif_to_unwritable_path(cbom, tmp_path, capsys):
    rc = main(["compliance", str(cbom), "--sarif", str(tmp_path / "no" / "c.sarif")])
    assert rc == 2 and "cannot write SARIF" in capsys.readouterr().err


def test_govern_to_unwritable_path(cbom, tmp_path, capsys):
    rc = main(["govern", str(cbom), "-o", str(tmp_path / "no" / "g.json")])
    assert rc == 2 and "cannot write governance result" in capsys.readouterr().err


def test_policy_init_to_unwritable_path(tmp_path, capsys):
    rc = main(["policy", "init", "-o", str(tmp_path / "no" / "governance.json")])
    assert rc == 2 and "cannot write" in capsys.readouterr().err


def test_merge_to_unwritable_path(cbom, tmp_path, capsys):
    rc = main(["merge", str(cbom), "-o", str(tmp_path / "no" / "m.json")])
    assert rc == 2 and "cannot write merged CBOM" in capsys.readouterr().err


# --------------------------------------------------------------------------- #
# a missing or malformed input file
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("cmd", ["validate", "compliance", "risk", "camm", "govern",
                                 "export", "merge"])
def test_missing_input_file(cmd, tmp_path, capsys):
    rc = main([cmd, str(tmp_path / "nope.json")])
    err = capsys.readouterr().err
    assert rc == 2 and "cannot read" in err and "Traceback" not in err


@pytest.mark.parametrize("cmd", ["validate", "compliance", "risk", "camm", "govern"])
def test_malformed_input_file(cmd, tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{{{")
    rc = main([cmd, str(bad)])
    err = capsys.readouterr().err
    assert rc == 2 and "not valid JSON" in err and "Traceback" not in err


def test_scan_missing_target(tmp_path, capsys):
    rc = main(["scan", str(tmp_path / "nope"), "--no-progress"])
    assert rc == 2 and "No such path" in capsys.readouterr().err


# --------------------------------------------------------------------------- #
# serve: a busy or privileged port
# --------------------------------------------------------------------------- #
def test_serve_reports_a_busy_port(capsys):
    import socket
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.listen(1)
    try:
        rc = main(["serve", "--port", str(port), "--no-browser"])
    finally:
        s.close()
    err = capsys.readouterr().err
    assert rc == 2
    assert "already in use" in err and "Traceback" not in err
    # it names a concrete way out
    assert f"--port {port + 1}" in err


# --------------------------------------------------------------------------- #
# the happy paths still behave
# --------------------------------------------------------------------------- #
def test_scan_writes_a_valid_cbom(cbom):
    doc = json.loads(cbom.read_text())
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.7"
    assert any("MD5" in (c.get("name") or "") for c in doc["components"])


def test_validate_exit_codes(cbom, tmp_path, capsys):
    assert main(["validate", str(cbom)]) == 0
    bad = tmp_path / "notacbom.json"
    bad.write_text('{"foo": 1}')
    assert main(["validate", str(bad)]) == 1
    assert "INVALID" in capsys.readouterr().err


def test_compliance_exit_code_signals_violations(cbom):
    # the fixture contains MD5, which BSI TR-02102-1 forbids
    assert main(["compliance", str(cbom)]) == 1


def test_policy_init_then_use_it(tmp_path, cbom):
    cfg = tmp_path / "governance.json"
    assert main(["policy", "init", "-o", str(cfg)]) == 0
    assert json.loads(cfg.read_text())
    assert main(["risk", str(cbom), "--config", str(cfg)]) == 0


def test_merge_combines_two_cboms(cbom, tmp_path):
    out = tmp_path / "merged.json"
    assert main(["merge", str(cbom), str(cbom), "-o", str(out)]) == 0
    assert json.loads(out.read_text())["components"]


def test_progress_never_touches_stdout(tmp_path, capsys):
    """`shorsight scan … > cbom.json` must yield parseable JSON on stdout."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    assert main(["scan", str(src), "--compact", "--no-summary"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["bomFormat"] == "CycloneDX"
