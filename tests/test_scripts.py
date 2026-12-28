"""The scripts of the client, with the real client and without the Proxmark."""

import os
import signal
import subprocess
import sys
import threading
import time

import pytest

from pm5mcp import config, scripts
from pm5mcp.engine import Engine
from pm5mcp.errors import PM5Error

pytestmark = pytest.mark.client


@pytest.fixture
def run(monkeypatch, tmp_path):
    """Writes a script, and runs it in an engine with nothing connected."""
    monkeypatch.setenv("PM5MCP_NO_USB", "1")
    monkeypatch.setattr(config, "PORT", "")
    monkeypatch.setattr(config, "CAPTURES", tmp_path / "my captures")
    engine = Engine()

    def run(name, content, args="", limit_s=20):
        path = tmp_path / name
        path.write_text(content)
        return engine.run(f"script run {path} {args}", limit_s, local=True)

    yield run
    engine.close()


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("a.py", "import pm3\npm3.pm3(None).console('rem it runs', False, False)"),
        ("a.cmd", "rem it runs\n"),
        ("a.lua", "core.console('rem it runs')"),
    ],
    ids=["python", "cmd", "lua"],
)
def test_every_kind_of_script_runs(run, name, content):
    result = run(name, content)
    assert "remark: it runs" in result.text
    assert result.code == 0
    assert "savepaths" not in result.text  # what the client says before is not of interest


def test_arguments_exit_code_and_folder(run):
    result = run("a.py", "import os, sys\nprint(sys.argv[1:], os.getcwd())\nsys.exit(1)", "-x 7")
    assert "['-x', '7']" in result.text
    assert "my captures" in result.text
    assert result.code < 0


def test_files_of_a_script_go_to_captures(run):
    text = run("a.cmd", "prefs show\n").text
    assert text.count(str(config.CAPTURES)) == 3


def test_a_crash_is_told_and_the_next_command_works(run):
    result = run("a.py", "import os, signal\nos.kill(os.getpid(), signal.SIGSEGV)")
    assert "The client crashed: SIGSEGV" in result.text
    assert run("b.cmd", "rem fine\n").code == 0


def test_the_time_limit_keeps_what_it_printed(run, monkeypatch):
    monkeypatch.setattr(scripts, "INTERRUPT_GRACE", 0.5)
    result = run("a.py", "import time\nprint('first')\ntime.sleep(60)", limit_s=1.5)
    assert result.interrupted
    assert result.code is None
    assert "first" in result.text
    assert result.seconds < 5


def test_what_it_prints_arrives_as_it_goes(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "CAPTURES", tmp_path)
    monkeypatch.setattr(scripts, "INTERRUPT_GRACE", 0.1)
    path = tmp_path / "a.py"
    path.write_text("import time\nprint('first')\ntime.sleep(60)")
    stop = threading.Event()

    def on_text(text):
        if "first" in text:
            stop.set()

    assert scripts.run(None, f"script run {path}", 20, stop, on_text).seconds < 10
    assert stop.is_set()


def test_if_the_port_fails_it_does_not_run(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "CAPTURES", tmp_path)
    path = tmp_path / "a.cmd"
    path.write_text("rem it runs\n")
    with pytest.raises(PM5Error, match=r"(?s)did not run the script.*invalid serial port"):
        scripts.run("/dev/does-not-exist", f"script run {path}", 20, threading.Event())


def test_if_the_server_dies_the_script_ends(tmp_path):
    script, pid = tmp_path / "a.py", tmp_path / "pid"
    script.write_text(
        f"import os, time\nopen({str(pid)!r}, 'w').write(f'{{os.getpid()}}\\n')\ntime.sleep(60)"
    )
    program = f"""
import threading
from pathlib import Path
from pm5mcp import config, scripts
config.CAPTURES = Path({str(tmp_path)!r})
scripts.run(None, "script run {script}", 60, threading.Event())
"""
    with subprocess.Popen([sys.executable, "-c", program]) as server:
        wait_for(lambda: pid.exists() and pid.read_text().endswith("\n"))
        server.send_signal(signal.SIGKILL)
    wait_for(lambda: not is_alive(int(pid.read_text())))


def is_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def wait_for(condition):
    deadline = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.05)
