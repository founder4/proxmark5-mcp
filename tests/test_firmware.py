import contextlib
import random
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from pm5mcp import config, dfu, elf, firmware, re_bridge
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


# --- Checks before flashing ---

GOOD = {
    "model": "PM5",
    "client": "Iceman/test",
    "battery": {"charge_pct": 80},
    "module": {"firmware": "1"},
}


class RecordingEngine:
    def __init__(self):
        self.commands = []

    @contextlib.contextmanager
    def exclusive(self, what):
        yield "/dev/test"

    def run(self, command, limit_s):
        self.commands.append(command)
        return Result(command, "", code=0, seconds=0.1)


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
    client_calls, engine = [], RecordingEngine()

    def run_client(args, log):
        client_calls.append(args)
        return "All done"

    monkeypatch.setattr(config, "LOGS", tmp_path)
    monkeypatch.setattr(firmware, "_run_client", run_client)
    firmware.flash(engine, parts)

    names = {"BOOTROM": str(firmware.BOOTROM), "OS": str(firmware.OS)}
    expected = [names.get(arg, arg) for arg in client_args or []]
    assert client_calls == ([["--port", "/dev/test", "--flash", *expected]] if client_args else [])
    assert [command.split(" -f ")[0] for command in engine.commands] == commands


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
