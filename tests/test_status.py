from pathlib import Path

import pytest

from pm5mcp import status
from pm5mcp.session import Result, clean

DATA = Path(__file__).parent / "data"
NEW = (DATA / "new.txt").read_text()
FACTORY = (DATA / "factory.txt").read_text()


@pytest.fixture(autouse=True)
def available_module(monkeypatch):
    monkeypatch.setattr(status.firmware, "module_version", lambda: "V10")


def parse(text):
    return status.parse_version(text) | status.parse_status(text)


def test_a_new_device():
    found = parse(NEW)
    assert found["versions_match"]
    assert found["model"] == "PM5"
    assert "(ok)" in found["fpga"]
    assert found["battery"] == {
        "charge_pct": 0,
        "volts": 3.4,
        "temperature_c": 37.9,
        "state": "charging 134 mA",
        "mah": 0,
        "mah_total": 474,
        "health_pct": 94,
    }
    assert found["module"]["firmware"] == "1"
    warnings = " / ".join(status.warnings(found))
    assert "Module on firmware 1" in warnings
    assert "Battery at 0 %" in warnings


class ModuleEngine:
    connection = "tcp:192.0.2.1"

    def run(self, command, limit_s):
        wifi = "[+] WiFi................ connected, IP 192.0.2.1\n[+] WiFi sleep.......... min"
        return Result(command, wifi if "wifi" in command else NEW, code=0, seconds=0.1)


def test_the_status_says_how_it_is_connected():
    found = status.read(ModuleEngine())
    assert found["connection"] == "tcp:192.0.2.1"
    assert found["module"]["wifi"] == "connected, IP 192.0.2.1"


def test_antennas():
    assert status.parse_antennas(NEW) == {
        "lf": "ok",
        "hf": "ok",
        "lf_125khz_v": 24.29,
        "hf_13_56mhz_v": 39.25,
    }


def test_factory_firmware():
    found = parse(FACTORY)
    assert not found["versions_match"]
    assert found["battery"] is found["module"] is found["fpga"] is None
    assert any("same version" in warning for warning in status.warnings(found))


def test_an_up_to_date_module_does_not_warn():
    found = parse(
        NEW.replace(
            "Firmware............ 1, link 921.6 kbps",
            "Firmware............ V10-3-gabc123 on ESP32-C2, link 1.5 Mbps",
        )
    )
    assert found["module"] == {
        "firmware": "V10-3-gabc123",
        "firmware_available": "V10",
        "link": "1.5 Mbps",
        "bluetooth": "BLE advertising",
    }
    assert not any("Module" in warning for warning in status.warnings(found))


@pytest.mark.parametrize(("degrees", "warns"), [(52.0, False), (56.0, True)])
def test_only_an_unusual_temperature_warns(degrees, warns):
    """Around 52 °C is normal after reading for a while: upstream issue #3646."""
    found = parse(NEW)
    found["battery"]["temperature_c"] = degrees
    assert any("let it rest" in warning for warning in status.warnings(found)) == warns


def test_clean_removes_colours_and_progress_bars():
    assert clean("\x1b[32mhello\x1b[0m\n10%\r50%\r100%\nend\r\n") == "hello\n100%\nend\n"
