import itertools
import os
import subprocess
import sys
import threading

import pytest

from pm5mcp import config, engine, inputs, ports, status
from pm5mcp.errors import BusyError, NoDeviceError, OtherProtocolError, PM5Error
from pm5mcp.session import Session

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


def test_a_firmware_with_another_protocol_is_not_tried_again(fake_engine, monkeypatch):
    def fail(port):
        attempts.append(port)
        raise OtherProtocolError("v13 and v14")

    attempts = []
    monkeypatch.setattr(engine, "Session", fail)
    with pytest.raises(OtherProtocolError):
        fake_engine._open()
    assert len(attempts) == 1


def test_the_session_tells_another_protocol_from_no_answer(monkeypatch, tmp_path):
    """The lines of the client, colours included, with more output after them."""
    fake = tmp_path / "client"
    fake.write_text(
        "#!/bin/sh\n"
        "printf '[!!] \\033[31mCapabilities structure version sent by Proxmark3 is not the one "
        "expected by this client! (v13 != v14)\\033[0m\\n'\n"
        "printf '[!!] Please flash the Proxmark3 with a version matching the client.\\n'\n"
        "printf 'one\\ntwo\\nthree\\nOFFLINE mode\\n'\n"
    )
    fake.chmod(0o700)
    monkeypatch.setattr(config, "CLIENT", fake)
    monkeypatch.setattr(config, "CAPTURES", tmp_path)
    with pytest.raises(OtherProtocolError, match="protocol v13 and the client v14"):
        Session("/dev/tty.test")


def test_with_another_protocol_only_the_client_is_known(monkeypatch):
    class Mute:
        def run(self, command, limit_s):
            raise OtherProtocolError("v13 and v14")

    monkeypatch.setattr(
        status, "run_offline", lambda command: " [ Client ]\n  Iceman/x-suspect 2026-12-28 21:32:46"
    )
    found = status.read_to_flash(Mute())
    assert not found["readable"]
    assert found["client"] == "Iceman/x-suspect"
    assert found["model"] is found["module"] is found["battery"] is None


def test_a_sniff_only_the_button_stops_is_never_interrupted(fake_engine, monkeypatch):
    """It would leave the Proxmark deaf to USB."""
    clock = itertools.count(step=10)
    monkeypatch.setattr(engine.time, "monotonic", lambda: next(clock))
    with pytest.raises(PM5Error, match="one short press"):
        fake_engine.finish(engine.Task("hf 15 sniff", "sniff", {}), needs_button=True)
    assert not fake_engine._interrupt.is_set()


def test_what_a_call_is_running_can_be_stopped(fake_engine, monkeypatch):
    def run(self, command, limit_s, interrupt, on_text):
        running.set()
        assert interrupt.wait(5)
        return "interrupted"

    running, results = threading.Event(), []
    monkeypatch.setattr(FakeSession, "run", run, raising=False)
    call = threading.Thread(target=lambda: results.append(fake_engine.run("hf mf autopwn", 900)))
    call.start()
    assert running.wait(5)
    assert fake_engine.foreground == "hf mf autopwn"
    fake_engine.stop_foreground()
    assert fake_engine.foreground == ""
    call.join(5)
    assert results == ["interrupted"]


def test_flashing_cannot_be_stopped(fake_engine):
    with fake_engine.exclusive("flashing"):
        with pytest.raises(BusyError, match="halfway"):
            fake_engine.stop_foreground()
        assert not fake_engine._interrupt.is_set()
    fake_engine.stop_foreground()  # once it has ended, there is nothing to complain about


# --- Ports ---


def test_ports_on_macos(monkeypatch):
    """Not every device says who made it: that one must not inherit the name of the previous."""
    listing = """
+-o proxmark5@02110000  <class IOUSBHostDevice, id 0x1, registered>
  |   "USB Vendor Name" = "proxmark.org"
  +-o IOUSBHostInterface@1  <class IOUSBHostInterface, id 0x2, registered>
      +-o IOSerialBSDClient  <class IOSerialBSDClient, id 0x3, registered>
            "IODialinDevice" = "/dev/tty.usbmodem1"
+-o USB Serial@02120000  <class IOUSBHostDevice, id 0x4, registered>
  |   "USB Product Name" = "USB Serial"
  +-o IOSerialBSDClient  <class IOSerialBSDClient, id 0x5, registered>
        "IODialinDevice" = "/dev/tty.usbserial-2"
"""
    monkeypatch.setattr(ports, "_output", lambda *_: listing)
    assert ports._macos_ports() == ["/dev/tty.usbmodem1"]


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


def test_the_name_of_a_capture_has_no_extension(tmp_path, monkeypatch):
    """The client would change it for its own, and the file would not be where we look for it."""
    monkeypatch.setattr(config, "CAPTURES", tmp_path)
    assert inputs.new_capture("card.v2", "x").name == "card_v2"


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
