# SPDX-License-Identifier: GPL-3.0-or-later
"""Turns the output of `hw version`, `hw status` and `hw tune` into data."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from . import firmware
from .errors import OtherProtocolError
from .ports import choose_port
from .session import run_offline

if TYPE_CHECKING:
    from .engine import Engine

LOW_CHARGE = 20  # percent
# With the module fitted, long reading sessions settle around 52 °C (upstream issue #3646)
HOT_BATTERY = 55


def read(engine: Engine) -> dict[str, Any]:
    """The status of the connected device, with its warnings."""
    version = engine.run("hw version", 15).text
    status = parse_version(version) | parse_status(engine.run("hw status", 20).text)
    if status["module"]:
        wifi = engine.run("pm5 bwm wifi status", 15).text
        status["module"]["wifi"] = _find(r"WiFi\.+ (.+)", wifi)
    return status | {"connection": engine.connection, "warnings": warnings(status)}


def read_to_flash(engine: Engine) -> dict[str, Any]:
    """Like `read`, but it also works when the firmware speaks another protocol.

    That is when it most needs flashing. Only the version of the client is known then.
    """
    try:
        return read(engine) | {"readable": True}
    except OtherProtocolError:
        unknown = parse_version(run_offline("hw version")) | parse_status("")
        return unknown | {"readable": False, "connection": choose_port()}


def _find(pattern: str, text: str) -> str | None:
    match = re.search(pattern, text, re.M)
    return match.group(1).strip() if match else None


def _find_number(pattern: str, text: str) -> float | None:
    found = _find(pattern, text)
    return float(found) if found else None


def parse_version(text: str) -> dict[str, Any]:
    client = _find(r"\[ Client \]\s*\n\s*(\S+)", text)
    bootrom = _find(r"^\s*Bootrom\.+ (\S+)", text)
    system = _find(r"^\s*OS\.+ (\S+)", text)
    fpga = re.search(r"Usercode\.+ (0x[0-9A-F]+) \( (.+?) \)", text)
    return {
        "model": _find(r"^\s*Firmware\.+ (\S+)", text),
        "client": client,
        "bootrom": bootrom,
        "os": system,
        "versions_match": bool(client) and client == bootrom == system,
        "fpga": f"{fpga.group(1)} ({fpga.group(2)})" if fpga else None,
        "flash_used_pct": _find_number(r"Used: \d+ bytes \(\s*(\d+)%\)", text),
    }


def parse_status(text: str) -> dict[str, Any]:
    return {
        "battery": _parse_battery(text),
        "module": _parse_module(text),
        "standalone_mode": _find(r"Installed StandAlone Mode\s*\n\[#\]\s+(.+)", text),
        "external_memory": _find(r"Memory size\.+ (.+)", text),
    }


def _parse_battery(text: str) -> dict[str, Any] | None:
    charge = re.search(r"Charge\.+ +(\d+) % +([\d.]+) V +(-?[\d.]+) C +(.+)", text)
    if not charge:
        return None
    battery: dict[str, Any] = {
        "charge_pct": int(charge.group(1)),
        "volts": float(charge.group(2)),
        "temperature_c": float(charge.group(3)),
        "state": charge.group(4).strip(),
    }
    capacity = re.search(r"Capacity\.+ +(\d+) / (\d+) mAh, health (\d+) %", text)
    if capacity:
        battery["mah"], battery["mah_total"], battery["health_pct"] = map(int, capacity.groups())
    return battery


def _parse_module(text: str) -> dict[str, Any] | None:
    module = re.search(
        r"\[#\] BWM\s*\n\[#\]\s+Firmware\.+ ([^\s,]+)(?: on [^,\n]+)?, link ([^,\n]+)(?:, (.+))?",
        text,
    )
    if not module:
        return None
    return {
        "firmware": module.group(1),
        "firmware_available": firmware.module_version(),
        "link": module.group(2),
        "bluetooth": module.group(3),
    }


def parse_antennas(text: str) -> dict[str, Any]:
    return {
        "lf": _find(r"LF antenna[ .(]+(\w+)", text),
        "hf": _find(r"HF antenna[ .(]+(\w+)", text),
        "lf_125khz_v": _find_number(r"125\.00 kHz \.+ ([\d.]+) V", text),
        "hf_13_56mhz_v": _find_number(r"13\.56 MHz\.+ ([\d.]+) V", text),
    }


def warnings(status: dict[str, Any]) -> list[str]:
    """What the user should know before trusting the device."""
    found = []
    if not status["versions_match"]:
        found.append(
            "Client, bootrom and OS are not the same version: build and flash before trusting any "
            "result"
        )
    if status["fpga"] and "(ok)" not in status["fpga"]:
        found.append("The FPGA is out of date")
    if battery := status["battery"]:
        if battery["charge_pct"] < LOW_CHARGE:
            found.append(f"Battery at {battery['charge_pct']} %")
        if battery["temperature_c"] > HOT_BATTERY:
            found.append(f"Battery at {battery['temperature_c']} °C: let it rest")
    if (module := status["module"]) and _is_outdated(module):
        found.append(
            f"Module on firmware {module['firmware']}; {module['firmware_available']} is available"
        )
    return found


def _is_outdated(module: dict[str, Any]) -> bool:
    def number(version: str) -> str:
        return version.lstrip("Vv").split("-")[0]  # "V10-3-gabc123" → "10"

    available = module["firmware_available"]
    return bool(available) and number(module["firmware"]) != number(available)
