# SPDX-License-Identifier: GPL-3.0-or-later
"""Finds the Proxmark's serial port, and who else is using it."""

from __future__ import annotations

import datetime as dt
import fcntl
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from . import config
from .errors import BusyError, NoDeviceError, PM5Error

USB_VENDOR = "proxmark.org"
WIRELESS = ("tcp:", "udp:", "ble:")
TCP_PORT = 18888  # the one the client takes if the address has none
LINUX_TTY = Path("/sys/class/tty")


def choose_port() -> str:
    if config.PORT:
        return config.PORT
    ports = usb_ports()
    if not ports and config.WIRELESS:
        return config.WIRELESS
    if not ports:
        raise NoDeviceError(
            "No Proxmark found over USB",
            "connect it switched on, using the USB-C port on the side of the button, or set "
            "PM5MCP_WIRELESS to use it without a cable",
        )
    if len(ports) > 1:
        raise NoDeviceError(
            f"{len(ports)} Proxmarks are connected: {', '.join(ports)}",
            "leave one or set PM5MCP_PORT",
        )
    return ports[0]


def is_wireless(port: str | None) -> bool:
    return (port or "").startswith(WIRELESS)


def is_at_hand() -> bool:
    """Whether it is worth opening for a command that can do without the Proxmark.

    Over the air there is no telling if it is there without trying, which takes long.
    """
    return not is_wireless(config.PORT) if config.PORT else bool(usb_ports())


def usb_ports() -> list[str]:
    """Ports of the Proxmarks connected over USB (same criterion as the official `pm3` script)."""
    if os.environ.get("PM5MCP_NO_USB"):
        return []
    return _macos_ports() if sys.platform == "darwin" else _linux_ports()


def _macos_ports() -> list[str]:
    ports = set()
    is_proxmark = False
    for line in _output("ioreg", "-r", "-c", "IOUSBHostDevice", "-l").splitlines():
        if "<class IOUSBHostDevice," in line:
            is_proxmark = False  # another device, which may not say who made it
        # Lines look like: "USB Vendor Name" = "proxmark.org"
        parts = line.split('"')
        if len(parts) < 4:
            continue
        name, value = parts[1], parts[3]
        if name == "USB Vendor Name":
            is_proxmark = value == USB_VENDOR
        elif name == "IODialinDevice" and is_proxmark:
            ports.add(value)
    return sorted(ports)


def _linux_ports() -> list[str]:
    def is_proxmark(tty: Path) -> bool:
        # `device` is the USB interface; the vendor is in the device above it
        candidates = (tty / "device" / up / "manufacturer" for up in ("..", "."))
        return any(c.is_file() and c.read_text().strip() == USB_VENDOR for c in candidates)

    return sorted(f"/dev/{tty.name}" for tty in LINUX_TTY.glob("ttyACM*") if is_proxmark(tty))


def programs_using(port: str) -> dict[int, str]:
    """Other programs holding the port, by process ID.

    On macOS each port has two names, and opening `/dev/cu.X` prevents opening `/dev/tty.X`.
    Over the air, only the programs of this computer that use Wi-Fi are known.
    """
    kind, _, address = port.partition(":")
    if is_wireless(port) and kind != "tcp":
        return {}
    if is_wireless(port):
        host, _, number = address.partition(":")
        what = [f"-iTCP@{host}:{number or TCP_PORT}"]
    else:
        what = [port, port.replace("/dev/tty.", "/dev/cu.")]
    try:
        holders = _output("lsof", "-nP", "-F", "p", *what)
    except PM5Error:
        return {}  # without lsof we just cannot say who it is
    pids = {int(line[1:]) for line in holders.split() if line.startswith("p")} - {os.getpid()}
    names = {pid: _program_name(pid) for pid in pids}
    return {pid: name for pid, name in names.items() if name}


def _program_name(pid: int) -> str:
    command = _output("ps", "-ww", "-o", "command=", "-p", str(pid)).split()
    if not command:
        return ""
    # For a Python program, the script says more than the interpreter
    script = next((word for word in command[1:] if word.endswith(".py")), command[0])
    return Path(script).name


def _output(program: str, *args: str) -> str:
    return subprocess.run(
        [config.tool(program), *args], capture_output=True, text=True, timeout=10, check=False
    ).stdout


class PortLock:
    """Keeps two servers from opening the same Proxmark at once."""

    def __init__(self, port: str) -> None:
        config.CACHE.mkdir(parents=True, exist_ok=True)
        self._path = config.CACHE / (re.sub(r"\W+", "_", port) + ".lock")
        self._descriptor: int | None = None

    def acquire(self, wait: float = 8) -> None:
        descriptor = os.open(self._path, os.O_RDWR | os.O_CREAT, 0o600)
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > deadline:
                    owner = os.pread(descriptor, 200, 0).decode(errors="replace")
                    os.close(descriptor)
                    raise BusyError(
                        f"Another process is using the Proxmark ({owner})", "wait until it finishes"
                    ) from None
                time.sleep(0.2)
        owner = json.dumps({"pid": os.getpid(), "since": f"{dt.datetime.now():%H:%M:%S}"})
        os.ftruncate(descriptor, 0)
        os.pwrite(descriptor, owner.encode(), 0)
        self._descriptor = descriptor

    def release(self) -> None:
        if self._descriptor is not None:
            os.close(self._descriptor)
            self._descriptor = None
