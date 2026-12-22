import itertools
import os
import subprocess
import sys

import pytest

from pm5mcp import config, engine, inputs, ports
from pm5mcp.errors import BusyError, NoDeviceError, PM5Error

OTHER = {1387: "other.py"}


class FakeSession:
    alive = True
    attempts = failing = 0

    def __init__(self, port):
        self.port = port
        FakeSession.attempts += 1
        if FakeSession.attempts <= FakeSession.failing:
            raise NoDeviceError("does not open")

    def close(self):
        pass


@pytest.fixture
def fake_engine(monkeypatch, tmp_path):
    FakeSession.attempts = FakeSession.failing = 0
    monkeypatch.setattr(config, "CACHE", tmp_path)
    monkeypatch.setattr(engine, "Session", FakeSession)
    monkeypatch.setattr(engine, "choose_port", lambda: "/dev/tty.test")
    monkeypatch.setattr(engine.time, "sleep", lambda seconds: None)
    created = engine.Engine()
    yield created
    created.close()


def test_it_waits_for_another_program_to_release_the_port(fake_engine, monkeypatch):
    FakeSession.failing = 8  # more than the 3 failures tolerated when nobody is to blame
    monkeypatch.setattr(engine, "programs_using", lambda port: OTHER)
    fake_engine._open()
    assert FakeSession.attempts == 9


def test_if_it_is_not_released_it_says_who_has_it(fake_engine, monkeypatch):
    FakeSession.failing = 10**9
    monkeypatch.setattr(engine, "PORT_WAIT", 0.05)
    monkeypatch.setattr(engine, "programs_using", lambda port: OTHER)
    with pytest.raises(BusyError, match=r"other\.py \(PID 1387\)"):
        fake_engine._open()


def test_with_nobody_to_blame_it_gives_up_at_the_third(fake_engine, monkeypatch):
    FakeSession.failing = 10**9
    monkeypatch.setattr(engine, "programs_using", lambda port: {})
    with pytest.raises(NoDeviceError):
        fake_engine._open()
    assert FakeSession.attempts == 3


def test_a_sniff_only_the_button_stops_is_never_interrupted(fake_engine, monkeypatch):
    """It would leave the Proxmark deaf to USB."""
    clock = itertools.count(step=10)
    monkeypatch.setattr(engine.time, "monotonic", lambda: next(clock))
    with pytest.raises(PM5Error, match="one short press"):
        fake_engine.finish(engine.Task("hf 15 sniff", "sniff", {}), needs_button=True)
    assert not fake_engine._interrupt.is_set()


# --- Ports ---


def test_programs_using_a_port_are_named_by_their_script(tmp_path):
    script, port = tmp_path / "other.py", tmp_path / "cu.x"
    script.write_text("import sys\nf = open(sys.argv[1])\nprint('ready', flush=True)\ninput()\n")
    port.touch()
    with (
        port.open(),
        subprocess.Popen(
            [sys.executable, script, port], stdin=subprocess.PIPE, stdout=subprocess.PIPE
        ) as other,
    ):
        other.stdout.readline()
        assert ports.programs_using(str(port)) == {other.pid: "other.py"}  # and not ourselves
        other.communicate(b"\n")


def test_ports_on_linux(tmp_path, monkeypatch):
    """A tree like the one in /sys: only the USB device from proxmark.org counts."""
    for number, vendor in enumerate(["Other", "proxmark.org"]):
        usb = tmp_path / f"usb{number}"
        (usb / "interface").mkdir(parents=True)
        (usb / "manufacturer").write_text(vendor + "\n")
        tty = tmp_path / "tty" / f"ttyACM{number}"
        tty.mkdir(parents=True)
        (tty / "device").symlink_to(usb / "interface")
    monkeypatch.setattr(ports, "LINUX_TTY", tmp_path / "tty")
    monkeypatch.setattr(ports.sys, "platform", "linux")
    monkeypatch.delenv("PM5MCP_NO_USB", raising=False)
    assert ports.usb_ports() == ["/dev/ttyACM1"]


# --- Files and programs ---


@pytest.mark.parametrize("folder", ["../../outside", "/etc", "my project", ""])
def test_captures_stay_in_their_folder(tmp_path, monkeypatch, folder):
    monkeypatch.setattr(config, "CAPTURES", tmp_path)
    path = inputs.new_capture("../x", folder)
    assert path.parent.parent == tmp_path
    assert path.parent.is_dir()


def test_captures_are_never_overwritten(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CAPTURES", tmp_path)
    first = inputs.new_capture("card", "x")
    first.with_suffix(".json").touch()
    assert inputs.new_capture("card", "x") != first


def test_programs_are_found_with_a_minimal_path():
    """MCP clients often start servers without /usr/sbin (ioreg, lsof) or Homebrew in PATH."""
    found = subprocess.run(
        [sys.executable, "-c", "from pm5mcp import config; print(config.tool('ps'))"],
        env={**os.environ, "PATH": "/nowhere"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert found.stdout.strip().endswith("/ps")
    assert {"/usr/sbin", "/opt/homebrew/bin"} <= set(config.SEARCH_PATH.split(os.pathsep))
