"""With the Proxmark connected and no cards on it: pytest -m hardware.

It does not flash or write to cards.
"""

import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import anyio
import pytest
from mcp import Client, StdioServerParameters

from pm5mcp import config
from pm5mcp.engine import Engine
from pm5mcp.ports import PortLock, choose_port

pytestmark = [pytest.mark.anyio, pytest.mark.hardware]

ENDLESS = "hf 14a reader -@"


def server(**env):
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "pm5mcp.server"],
        env={**os.environ, "PM5MCP_IDLE": "1", **env},
    )


@pytest.fixture
async def client():
    async with Client(server()) as connected:
        yield connected


async def call(client, tool, /, **arguments):
    result = await client.call_tool(tool, arguments)
    assert not result.is_error, result.content[0].text
    return json.loads(result.content[0].text)


async def assert_it_answers(client):
    assert "ok" in (await call(client, "pm5_run", command="hw ping"))["text"]


async def test_status_and_antennas(client):
    status = await call(client, "pm5_status", antennas=True)
    assert status["model"] == "PM5"
    assert status["antennas"]["hf"] == status["antennas"]["lf"] == "ok"


async def test_time_limit_and_next_command(client):
    answer = await call(client, "pm5_run", command=ENDLESS, seconds=1)
    assert answer["interrupted"]
    assert answer["seconds"] < 4
    await assert_it_answers(client)


async def test_background_task(client):
    await call(client, "pm5_run", command=ENDLESS, background=True, seconds=60)
    refused = await client.call_tool("pm5_run", {"command": "hw ping"})
    assert refused.is_error
    assert "busy" in refused.content[0].text
    assert not (await call(client, "pm5_task"))["done"]
    assert (await call(client, "pm5_task", action="stop"))["done"]
    await assert_it_answers(client)


# iso15693 and iclass are missing on purpose: they need somebody to press the button
@pytest.mark.parametrize("protocol", ["14a", "14b", "felica", "topaz"])
async def test_sniff_without_signal(client, protocol):
    await call(client, "pm5_sniff", action="start", protocol=protocol)
    await anyio.sleep(1)
    assert (await call(client, "pm5_sniff", action="view"))["running"]
    collected = await call(client, "pm5_sniff", action="stop", name=f"test_{protocol}")
    if collected["saved"]:
        Path(collected["file"]).unlink()
    await assert_it_answers(client)


def made_up_ntag213():
    """A dump like those of `hf mfu dump`: 56 bytes of header and 45 pages."""
    uid = bytes.fromhex("04112233445566")
    check_0 = 0x88 ^ uid[0] ^ uid[1] ^ uid[2]
    check_1 = uid[3] ^ uid[4] ^ uid[5] ^ uid[6]
    pages = uid[:3] + bytes([check_0]) + uid[3:] + bytes([check_1])
    version, last_page = bytes.fromhex("0004040201000F03"), b"\x2c"
    return version + bytes(3) + last_page + bytes(44) + pages.ljust(45 * 4, b"\0")


def made_up_classic():
    block_0 = bytes.fromhex("1122334444080400") + bytes(8)
    trailer = bytes.fromhex("FFFFFFFFFFFF FF078069 FFFFFFFFFFFF")
    return (block_0 + bytes(32) + trailer) + (bytes(48) + trailer) * 15


@pytest.mark.parametrize(
    ("kind", "content"), [("ntag", made_up_ntag213()), ("mifare_classic_1k", made_up_classic())]
)
async def test_emulate_and_stop(client, tmp_path, kind, content):
    path = tmp_path / "tag.bin"
    path.write_bytes(content)
    await call(client, "pm5_emulate", action="start", file=str(path), kind=kind)
    await anyio.sleep(2.5)  # longer than the session lasts when idle
    assert not (await call(client, "pm5_task"))["done"]
    assert (await call(client, "pm5_emulate", action="stop"))["stopped"]
    await assert_it_answers(client)


async def test_the_port_is_released(client):
    await assert_it_answers(client)
    await anyio.sleep(2.5)
    lock = PortLock(choose_port())
    lock.acquire(wait=0)
    lock.release()


async def test_without_a_card(client):
    assert (await call(client, "pm5_identify", band="hf"))["hf"]["found"] is None
    dump = await call(client, "pm5_dump", kind="ntag", name="test_without_card")
    assert not dump["saved"]
    assert not dump["complete"]
    refused = await client.call_tool("pm5_write_ntag", {"pages": {"6": "00000000"}})
    assert refused.is_error
    assert "nothing was written" in refused.content[0].text


async def test_the_audit_log(client):
    before = config.AUDIT.stat().st_size if config.AUDIT.exists() else 0
    await call(client, "pm5_run", command="hw dbg -1")
    entry = json.loads(config.AUDIT.read_bytes()[before:].splitlines()[0])
    assert entry["command"] == "hw dbg -1"


async def wait_until_gone(pid):
    with anyio.fail_after(3):
        while True:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            await anyio.sleep(0.1)


async def test_if_the_server_dies_the_port_is_freed():
    program = """
import os, signal
from pm5mcp.engine import Engine
engine = Engine()
engine.launch("hf 14a sniff -i", 60)
print(engine._session.process.pid, flush=True)
os.kill(os.getpid(), signal.SIGKILL)
"""
    killed = subprocess.run(
        [sys.executable, "-c", program], capture_output=True, text=True, timeout=30, check=False
    )
    assert killed.returncode == -signal.SIGKILL, killed.stderr
    await wait_until_gone(int(killed.stdout))
    engine = Engine()
    assert "ok" in engine.run("hw ping", 10).text
    engine.close()


def test_a_script_uses_the_proxmark_and_lets_it_go(tmp_path):
    script = tmp_path / "ping.py"
    script.write_text("import pm3\npm3.pm3().console('hw ping', False, False)")
    engine = Engine()
    for command in ("hw ping", f"script run {script}", "hw ping"):
        assert "ok" in engine.run(command, 20).text
    engine.close()


async def test_closing_the_server_during_a_sniff_leaves_the_proxmark_well():
    async with Client(server()) as client:
        await call(client, "pm5_sniff", action="start")
        await anyio.sleep(1)
    async with Client(server()) as client:
        await assert_it_answers(client)


async def test_firmware_backup_in_a_folder_with_spaces(tmp_path):
    notices = []

    async def progress(done, total, message):
        notices.append(message)

    elsewhere = server(PM5MCP_ROOT=str(tmp_path / "my folder"), PM5MCP_REPO=str(config.REPO))
    async with Client(elsewhere) as client:
        result = await client.call_tool(
            "pm5_firmware", {"action": "backup"}, progress_callback=progress
        )
        assert not result.is_error, result.content[0].text
        backup = json.loads(result.content[0].text)
        assert backup["both_reads_identical"]
        assert set(backup["sha256"]) == {"internal_flash.bin", "external_flash.bin"}
        assert "reading" in notices[0]
        listed = await call(client, "pm5_firmware", action="list")
        assert listed["backups"] == [backup["file"]]
        compared = await call(client, "pm5_firmware", action="compare")
        assert all(image["identical"] for image in compared["result"])
