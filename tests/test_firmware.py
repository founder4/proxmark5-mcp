import contextlib
import random
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from pm5mcp import config, dfu, elf, firmware, re_bridge, status
from pm5mcp.errors import NotAllowedError, PM5Error
from pm5mcp.session import Result

needs_binutils = pytest.mark.skipif(
    not shutil.which("arm-none-eabi-ld", path=config.SEARCH_PATH), reason="no ARM binutils"
)


@pytest.fixture(scope="module")
def dump():
    """What the flash of a device running the built firmware would hold."""
    flash = bytearray(b"\xff" * firmware.FLASH_SIZE)
    for image in (firmware.BOOTROM, firmware.OS):
        for segment in elf.segments(image):
            start = segment.flash_address - elf.FLASH_BASE
            flash[start : start + len(segment.data)] = segment.data
    return bytes(flash)


@pytest.mark.images
def test_compare(dump):
    assert elf.compare(dump, firmware.BOOTROM)["identical"]
    assert elf.compare(dump, firmware.OS)["identical"]
    changed = bytearray(dump)
    changed[0x300] ^= 1
    assert elf.compare(bytes(changed), firmware.BOOTROM)["different_bytes"] == 1


@pytest.mark.images
def test_module_version():
    assert re.match(r"V\d+", firmware.module_version())


def version_information(state, version=b"Iceman/master/v4.1-2-gabc", magic=b"PM5V"):
    """The `version_information_t` of the Proxmark3 source, between other things."""
    return b"\xffPM3V\x80A\x00 |A\0" + magic + bytes([1, 1, state]) + version.ljust(50, b"\0")


@pytest.mark.parametrize(
    ("data", "version"),
    [
        (version_information(0), "Iceman/master/v4.1-2-gabc-unclean"),
        (version_information(1), "Iceman/master/v4.1-2-gabc"),
        (version_information(2), "Iceman/master/v4.1-2-gabc-suspect"),
        (version_information(2, b"MyFork/x/v1"), "MyFork/x/v1-suspect"),
        (version_information(1, magic=b"XXXX"), None),
    ],
)
def test_versions_are_those_that_the_client_shows(data, version):
    assert firmware.image_version(data) == version


@pytest.mark.images
@pytest.mark.client
def test_the_built_images_are_of_the_version_of_the_client():
    client = status.parse_version(status.run_offline("hw version"))["client"]
    assert client
    assert firmware.built_version(firmware.BOOTROM) == client
    assert firmware.built_version(firmware.OS) == client


# --- Checks before flashing ---

GOOD = {
    "readable": True,
    "model": "PM5",
    "client": "Iceman/test",
    "battery": {"charge_pct": 80},
    "module": {"firmware": "1"},
    "connection": "/dev/test",
}


class RecordingEngine:
    def __init__(self, code=0):
        self.commands = []
        self.code = code

    @contextlib.contextmanager
    def exclusive(self, what):
        yield "/dev/test"

    def run(self, command, limit_s):
        self.commands.append(command)
        return Result(command, "", code=self.code, seconds=0.1)


@pytest.fixture
def ready_to_flash(monkeypatch, tmp_path):
    (tmp_path / "armsrc").mkdir()
    (tmp_path / "Makefile.platform").write_text("PLATFORM=PM5\nPLATFORM_EXTRAS=BWM\n")
    monkeypatch.setattr(config, "REPO", tmp_path)
    monkeypatch.setattr(firmware, "backups", lambda: [Path("x")])
    monkeypatch.setattr(firmware, "built_version", lambda image: GOOD["client"])


@pytest.mark.usefixtures("ready_to_flash")
def test_flashing_allowed():
    firmware.check_flash(["bootrom", "os", "fpga", "module"], GOOD)


@pytest.mark.usefixtures("ready_to_flash")
@pytest.mark.parametrize(
    ("parts", "change", "reason"),
    [
        ([], {}, "Valid"),
        (["everything"], {}, "Valid"),
        (["os"], {"model": "PM3"}, "PM5"),
        (["os"], {"client": "other"}, "same version"),
        (["bootrom"], {"client": "other"}, "same version"),
        (["module"], {"module": None}, "not detected"),
        (["module"], {"battery": None}, "battery"),
        (["module"], {"battery": {"charge_pct": 49}}, "battery"),
    ],
)
def test_flashing_rejected(parts, change, reason):
    with pytest.raises(NotAllowedError, match=reason):
        firmware.check_flash(parts, GOOD | change)


@pytest.mark.usefixtures("ready_to_flash")
def test_flashing_over_the_air():
    over_the_air = GOOD | {"connection": "tcp:192.0.2.1"}
    firmware.check_flash(["os", "fpga"], over_the_air)
    for part in ("bootrom", "module"):
        with pytest.raises(NotAllowedError, match="USB cable"):
            firmware.check_flash(["os", part], over_the_air)
    for battery in ({"charge_pct": 49}, None):
        with pytest.raises(NotAllowedError, match="over the air needs 50 %"):
            firmware.check_flash(["os"], over_the_air | {"battery": battery})


def test_no_firmware_backup_over_the_air(tmp_path, monkeypatch):
    class WirelessEngine(RecordingEngine):
        @contextlib.contextmanager
        def exclusive(self, what):
            yield "tcp:192.0.2.1"

    monkeypatch.setattr(config, "FIRMWARE", tmp_path)
    with pytest.raises(NotAllowedError, match="USB cable"):
        firmware.back_up(WirelessEngine())
    assert not list(tmp_path.iterdir())


UNREADABLE = {"readable": False, "model": None, "battery": None, "module": None}


@pytest.mark.usefixtures("ready_to_flash")
@pytest.mark.parametrize("parts", [["os"], ["os", "fpga"], ["bootrom", "os"]])
def test_the_os_can_be_flashed_over_one_that_speaks_another_protocol(parts):
    firmware.check_flash(parts, GOOD | UNREADABLE)
    with pytest.raises(NotAllowedError, match="same version"):
        firmware.check_flash(parts, GOOD | UNREADABLE | {"client": "other"})


@pytest.mark.usefixtures("ready_to_flash")
@pytest.mark.parametrize("parts", [["bootrom"], ["fpga"], ["module"], ["os", "module"]])
def test_the_rest_waits_until_the_client_understands_the_device(parts):
    with pytest.raises(NotAllowedError, match="os first"):
        firmware.check_flash(parts, GOOD | UNREADABLE)


@pytest.mark.usefixtures("ready_to_flash")
def test_no_backup_no_flashing(monkeypatch):
    monkeypatch.setattr(firmware, "backups", list)
    with pytest.raises(NotAllowedError, match="backup"):
        firmware.check_flash(["os"], GOOD)


@pytest.mark.usefixtures("ready_to_flash")
def test_a_build_without_module_support_is_not_flashed():
    """It would leave a device with a battery module unable to manage it."""
    (config.REPO / "Makefile.platform").write_text("PLATFORM=PM5\n")
    with pytest.raises(NotAllowedError, match="no support"):
        firmware.check_flash(["os"], GOOD)
    firmware.check_flash(["os"], GOOD | {"module": None})


@pytest.mark.parametrize(
    ("parts", "client_args", "commands"),
    [
        (["bootrom"], ["--unlock-bootloader", "--image", "BOOTROM", "--no-fpga", "--no-bwm"], []),
        (["os"], ["--image", "OS", "--no-fpga", "--no-bwm"], []),
        (["os", "fpga"], ["--image", "OS", "--no-bwm"], []),
        (["os", "fpga", "module"], ["--image", "OS"], []),
        (["fpga"], None, ["pm5 fpga upgrade"]),
        (["fpga", "module"], None, ["pm5 fpga upgrade", "pm5 bwm upgrade"]),
    ],
)
def test_only_the_chosen_parts_are_flashed(tmp_path, monkeypatch, parts, client_args, commands):
    client_calls, upgrades = [], []

    def run_client(args, log):
        if "-c" in args:
            upgrades.append(args[-1])
            return "FPGA firmware upgrade successful, BWM firmware upload finalized."
        client_calls.append(args)
        return "All done"

    monkeypatch.setattr(config, "LOGS", tmp_path)
    monkeypatch.setattr(firmware, "_run_client", run_client)
    flashed = firmware.flash(RecordingEngine(), parts)

    names = {"BOOTROM": str(firmware.BOOTROM), "OS": str(firmware.OS)}
    expected = [names.get(arg, arg) for arg in client_args or []]
    assert client_calls == ([["--port", "/dev/test", "--flash", *expected]] if client_args else [])
    assert [command.split(" -f ")[0] for command in upgrades] == commands
    assert len(flashed["logs"]) == bool(client_args) + len(commands)


@pytest.mark.parametrize("part", ["fpga", "module"])
def test_an_upgrade_without_confirmation_is_a_failure(tmp_path, monkeypatch, part):
    monkeypatch.setattr(config, "LOGS", tmp_path)
    monkeypatch.setattr(firmware, "_run_client", lambda args, log: "The update result is unknown.")
    with pytest.raises(PM5Error, match="did not end well"):
        firmware.flash(RecordingEngine(), [part])


FLASHING = {
    "client": "config.CLIENT = fake; firmware._run_client(['--flash'], folder / 'log.txt')",
    "dfu": "config.tool = lambda *_: str(fake); dfu.check = lambda _: None; dfu.recover(fake)",
}


@pytest.mark.parametrize("how", FLASHING)
def test_flashing_goes_on_if_the_server_dies(tmp_path, how):
    """Through a pipe, the client would die the next time it printed something."""
    fake, written = tmp_path / "fake", tmp_path / "written"
    fake.write_text(
        "#!/bin/sh\nfor i in 1 2 3 4 5 6; do\n"
        f"echo block $i; echo $i >> '{written}'; sleep 0.1\ndone\n"
    )
    fake.chmod(0o700)
    server = f"""
from pathlib import Path
from pm5mcp import config, dfu, firmware
folder = config.LOGS = Path({str(tmp_path)!r})
fake = folder / "fake"
{FLASHING[how]}
"""
    with subprocess.Popen([sys.executable, "-c", server]) as process:
        wait_for(written.exists)
        process.send_signal(signal.SIGKILL)
    assert written.read_text().split()[-1] != "6"  # it was halfway
    wait_for(lambda: written.read_text().split()[-1] == "6")


def wait_for(condition):
    deadline = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.02)


@pytest.mark.parametrize("saved", [True, False])
def test_a_backup_says_if_the_external_memory_is_missing(tmp_path, monkeypatch, saved):
    flash = bytearray(firmware.FLASH_SIZE)
    flash[3], flash[7] = 0x20, 0x08

    def dump_flash(port, output):
        path = output.with_suffix(".bin")
        path.write_bytes(flash)
        if saved:
            (output.parent / "external_flash.bin").write_bytes(b"x")
        return path

    monkeypatch.setattr(config, "FIRMWARE", tmp_path)
    monkeypatch.setattr(firmware, "_dump_flash", dump_flash)
    answer = firmware.back_up(RecordingEngine(code=0 if saved else -1))
    assert ("warning" in answer) != saved
    assert Path(answer["file"]).is_file()


@pytest.mark.parametrize(
    ("built", "steps"), [("v4-gabc1234", ["make -j"]), ("v4-gffff", ["make clean", "make -j"])]
)
def test_another_version_is_built_from_scratch(monkeypatch, built, steps):
    done = []
    monkeypatch.setattr(firmware, "built_version", lambda image: built)
    monkeypatch.setattr(firmware, "_in_repo", lambda *command: done.append(" ".join(command)))
    firmware._make("abc1234")
    assert [re.sub(r"\d+$", "", step) for step in done] == steps


@pytest.mark.images
def test_only_intact_internal_flash_backups_count(tmp_path, monkeypatch, dump):
    monkeypatch.setattr(config, "FIRMWARE", tmp_path)
    folder = tmp_path / "backups" / "2026"
    folder.mkdir(parents=True)
    flash, external = folder / "flash.bin", folder / "external.bin"
    flash.write_bytes(dump)
    external.write_bytes(bytes(firmware.FLASH_SIZE))
    firmware._write_checksums(folder, [flash, external])
    assert firmware.backups() == [flash]
    flash.write_bytes(dump[:-1] + b"\0")
    assert firmware.backups() == []


def test_dfu_rejects_what_is_not_firmware(tmp_path):
    path = tmp_path / "x.bin"
    path.write_bytes(bytes(0x6000))
    with pytest.raises(NotAllowedError):
        dfu.recover(path)


# --- Preparing it for Ghidra ---


@needs_binutils
@pytest.mark.images
def test_each_part_is_mapped_at_its_address(tmp_path, dump):
    path = tmp_path / "dump.bin"
    path.write_bytes(dump)
    prepared = re_bridge.prepare(path, tmp_path / "re")
    mapped = {s.run_address: s.data for s in elf.segments(Path(prepared["bootrom"]["elf"]))}
    original = {s.run_address: s.data for s in elf.segments(firmware.BOOTROM)}
    assert set(mapped) == {elf.FLASH_BASE, re_bridge.RAM_BASE}
    assert mapped[re_bridge.RAM_BASE].startswith(original[re_bridge.RAM_BASE])


@needs_binutils
@pytest.mark.images
@pytest.mark.parametrize("image", [firmware.BOOTROM, firmware.OS_WITH_SYMBOLS])
def test_function_starts_match_the_symbols(image):
    readelf = config.tool("arm-none-eabi-readelf")
    table = subprocess.run([readelf, "-sW", image], capture_output=True, text=True, check=True)
    rows = [line.split() for line in table.stdout.splitlines()]
    functions = {int(row[1], 16) & ~1 for row in rows if len(row) > 7 and row[3] == "FUNC"}
    assert len(functions) > 100
    for _, address, code in elf.segments(image):
        marked = {address + start for start in re_bridge.function_starts(code)}
        inside = {function for function in functions if address <= function < address + len(code)}
        if len(inside) > 100:
            assert len(marked & functions) / len(marked) > 0.98
            assert len(marked & inside) / len(inside) > 0.75


def test_only_firmware_is_prepared(tmp_path):
    path = tmp_path / "x.bin"
    path.write_bytes(random.Random(1).randbytes(0x6000))
    with pytest.raises(PM5Error):
        re_bridge.prepare(path, tmp_path / "re")
