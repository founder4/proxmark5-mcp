"""The whole server, over stdio and the real protocol, without touching the Proxmark."""

import json
import os
import re
import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters
from mcp.shared.exceptions import MCPError
from mcp.types import ElicitResult

from pm5mcp import app, audit, config
from pm5mcp.errors import PM5Error
from pm5mcp.session import Result
from pm5mcp.tools import cards, commands, flashing

pytestmark = [pytest.mark.anyio, pytest.mark.client]

FREEZE = {"command": "hf mf gen3freeze"}
YES = ElicitResult(action="accept", content={"confirm": True})
NO = ElicitResult(action="decline")


class User:
    """Answers the questions of the server, and remembers them."""

    def __init__(self, answer):
        self.answer = answer
        self.questions = []

    async def __call__(self, context, params):
        self.questions.append(params.message)
        return self.answer


def server(home, **env):
    apart = {
        # A port that does not exist: anything trying to use the Proxmark would fail
        "PM5MCP_PORT": "/dev/does-not-exist",
        "HOME": str(home),
        # So that the tests leave nothing in the real captures and logs
        "PM5MCP_ROOT": str(home / "workspace"),
        "PM5MCP_REPO": str(config.REPO),
        "PM5MCP_CLIENT": str(config.CLIENT),
    }
    return StdioServerParameters(
        command=sys.executable, args=["-m", "pm5mcp.server"], env={**os.environ, **apart, **env}
    )


def without_device(home):
    return server(home, PM5MCP_PORT="", PM5MCP_NO_USB="1")


def text(result):
    return result.content[0].text


def data(result):
    assert not result.is_error, text(result)
    return json.loads(text(result))


async def test_the_tools(tmp_path):
    async with Client(server(tmp_path)) as client:
        tools = (await client.list_tools()).tools
    assert len(tools) == 15
    assert all(tool.description and tool.annotations for tool in tools)
    # The agent does not even get to see that permissions exist
    assert not [tool.name for tool in tools if "permission" in json.dumps(tool.input_schema)]


async def test_commands(tmp_path):
    async with Client(server(tmp_path)) as client:
        found = data(await client.call_tool("pm5_commands", {"search": "sniff 14a"}))
        assert found["commands"][0]["command"] == "hf 14a sniff"
        found = data(await client.call_tool("pm5_commands", FREEZE))
        assert found["risk"] == "irreversible"


# --- Permissions ---


@pytest.mark.parametrize(
    "answer",
    [NO, ElicitResult(action="cancel"), ElicitResult(action="accept", content={"confirm": False})],
    ids=["decline", "cancel", "unticked"],
)
async def test_without_permission_nothing_runs(tmp_path, answer):
    user = User(answer)
    async with Client(server(tmp_path), elicitation_callback=user) as client:
        result = await client.call_tool("pm5_run", FREEZE)
    assert len(user.questions) == 1
    assert "gen3freeze" in user.questions[0]
    assert result.is_error
    assert "has not confirmed" in text(result)
    assert ("without ticking" in text(result)) == (answer.action == "accept")


async def test_with_permission_it_reaches_the_device(tmp_path):
    async with Client(server(tmp_path), elicitation_callback=User(YES)) as client:
        result = await client.call_tool("pm5_run", FREEZE)
    # It gets past the permission and fails later, as there is no Proxmark on that port
    assert result.is_error
    assert "could not open the Proxmark" in text(result)


@pytest.mark.parametrize(
    "forged", [{"confirm": True}, {"action": "accept", "data": {"confirm": True}}]
)
async def test_the_agent_cannot_give_itself_permission(tmp_path, forged):
    async with Client(server(tmp_path), elicitation_callback=User(NO)) as client:
        result = await client.call_tool("pm5_run", FREEZE | {"permission": forged})
    assert result.is_error
    assert "could not open" not in text(result)


async def test_a_client_without_confirmations_runs_nothing(tmp_path):
    async with Client(server(tmp_path)) as client:
        with pytest.raises(MCPError, match="elicitation"):
            await client.call_tool("pm5_run", FREEZE)


async def test_reading_does_not_ask(tmp_path):
    user = User(NO)
    async with Client(server(tmp_path), elicitation_callback=user) as client:
        await client.call_tool("pm5_run", {"command": "hw version"})
    assert not user.questions


async def test_flashing_that_is_not_possible_does_not_bother_the_user(tmp_path):
    user = User(YES)
    async with Client(server(tmp_path), elicitation_callback=user) as client:
        result = await client.call_tool("pm5_flash", {"parts": ["bootrom"]})
    assert result.is_error
    assert not user.questions


@pytest.mark.parametrize(
    ("command", "reason"),
    [
        ("quit", "cannot be run"),
        ("mqtt send", "external server"),
        ("hf mf wr", "is not an exact"),
        ("hw version; quit", "One command"),
    ],
)
async def test_blocked_and_invalid(tmp_path, command, reason):
    async with Client(server(tmp_path)) as client:
        result = await client.call_tool("pm5_run", {"command": command})
    assert result.is_error
    assert reason in text(result)


# --- Cards, with a made-up tag ---

NTAG213 = "00 04 04 02 01 00 0F 03"
ULTRALIGHT_EV1 = "00 04 03 01 01 00 0B 03"
UNKNOWN = ""


class FakeEngine:
    """Answers like the Proxmark with a tag on it. `versions`: what each GET_VERSION returns."""

    task = None

    def __init__(self, *versions, output="", code=0, saves=True, content=b""):
        self.versions = list(versions)
        self.output = output
        self.code = code
        self.saves = saves
        self.content = content
        self.written = {}

    def run(self, command, *_, **__):
        return Result(command, self._answer(command), code=self.code, seconds=0.1)

    def _answer(self, command):
        if command.startswith("hf 14a raw -sc 1B"):
            return "[+] 00 00 [ AA BB ]" if command[17:] == self.written.get(43) else "[+] 00"
        if command == "hf 14a raw -sc 60":
            version = self.versions.pop(0) if len(self.versions) > 1 else self.versions[0]
            return f"[+] {version} [ AA BB ]" if version else "[!] nothing"
        if read := re.match(r"hf mfu rdbl -b (\d+)", command):
            page = int(read[1])
            shown = "00000000" if page == 43 else self.written.get(page, "00000000")
            stored = bytes.fromhex(shown).hex(" ").upper()
            return f"[=] {page:02d}/0x{page:02X} | {stored} | ...."
        if write := re.match(r"hf mfu wrbl -b (\d+) -d (\w+)", command):
            self.written[int(write[1])] = write[2]
        if self.saves and (dump := re.search(r' dump .*-f "(.+?)"', command)):
            Path(dump[1] + ".bin").write_bytes(self.content)
        return self.output


@pytest.fixture
def private_folders(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "CAPTURES", tmp_path)
    monkeypatch.setattr(audit, "record", lambda **_: None)


@pytest.mark.usefixtures("private_folders")
@pytest.mark.parametrize(
    ("versions", "page", "answer", "asks", "writes"),
    [
        pytest.param([NTAG213], 18, NO, False, True, id="user data"),
        pytest.param([ULTRALIGHT_EV1], 18, NO, True, False, id="same page, password on an EV1"),
        pytest.param([NTAG213], 43, NO, True, False, id="password, refused"),
        pytest.param([NTAG213], 43, YES, True, True, id="password, confirmed"),
        pytest.param([UNKNOWN], 18, NO, True, False, id="unknown tag"),
        pytest.param([NTAG213, ULTRALIGHT_EV1], 18, YES, False, False, id="swapped after looking"),
    ],
)
async def test_only_delicate_pages_ask(monkeypatch, versions, page, answer, asks, writes):
    fake, user = FakeEngine(*versions), User(answer)
    monkeypatch.setattr(cards, "engine", fake)
    async with Client(app.mcp, elicitation_callback=user) as client:
        result = await client.call_tool("pm5_write_ntag", {"pages": {str(page): "01020304"}})
    assert bool(user.questions) == asks
    assert fake.written == ({page: "01020304"} if writes else {})
    assert result.is_error != writes


@pytest.mark.usefixtures("private_folders")
@pytest.mark.parametrize(
    ("output", "complete"),
    [
        ("[+] Saved 180 bytes to binary file", True),
        ("[!] Partial dump created. (16 of 20 blocks)", False),  # upstream issue #4145
        ("[!] Dump file is PARTIAL complete", False),
    ],
)
async def test_a_partial_dump_is_not_called_complete(monkeypatch, output, complete):
    monkeypatch.setattr(cards, "engine", FakeEngine(output=output))
    async with Client(app.mcp) as client:
        dump = data(await client.call_tool("pm5_dump", {"kind": "ntag", "name": "card"}))
    assert dump["saved"]
    assert dump["complete"] == complete


@pytest.mark.usefixtures("private_folders")
async def test_a_failed_dump_does_not_claim_the_files_of_another(monkeypatch, tmp_path):
    (tmp_path / "nfc_hf").mkdir()
    (tmp_path / "nfc_hf" / "card2.bin").touch()
    monkeypatch.setattr(cards, "engine", FakeEngine(output="[!] no tag", code=-1, saves=False))
    async with Client(app.mcp) as client:
        dump = data(await client.call_tool("pm5_dump", {"kind": "ntag", "name": "card"}))
    assert (dump["saved"], dump["complete"], dump["files"]) == (False, False, [])


@pytest.mark.usefixtures("private_folders")
@pytest.mark.parametrize(("pages", "complete"), [(42, False), (45, True)])
async def test_a_dump_that_the_client_spoils_is_not_complete(monkeypatch, pages, complete):
    content = bytes.fromhex("0FFF040201000F03") + bytes(48 + 4 * pages)
    monkeypatch.setattr(cards, "engine", FakeEngine(content=content))
    async with Client(app.mcp) as client:
        dump = data(await client.call_tool("pm5_dump", {"kind": "ntag", "name": "clone"}))
    assert dump["saved"]
    assert dump["complete"] == complete
    assert ("pages [40, 41]" in dump.get("warning", "")) != complete


class Busy:
    """An engine with a command of another call running, which has a key in it."""

    task = None

    def __init__(self):
        self.foreground = "hf mf autopwn -k 4D3A99C351DD"

    def run(self, *_, **__):
        raise PM5Error(f"The Proxmark is busy with `{self.foreground}`")

    def stop_foreground(self):
        self.foreground = ""


async def test_a_call_that_has_not_returned_can_be_seen_and_stopped(monkeypatch):
    busy = Busy()
    monkeypatch.setattr(commands, "engine", busy)
    async with Client(app.mcp) as client:
        seen = data(await client.call_tool("pm5_task", {}))
        stopped = data(await client.call_tool("pm5_task", {"action": "stop"}))
    assert (seen["kind"], seen["done"]) == ("foreground", False)
    assert "4D3A99C351DD" not in json.dumps([seen, stopped])
    assert stopped["done"]
    assert not busy.foreground


async def test_errors_do_not_show_keys(monkeypatch):
    monkeypatch.setattr(commands, "engine", Busy())
    async with Client(app.mcp, elicitation_callback=User(NO)) as client:
        result = await client.call_tool("pm5_run", {"command": "hf 14a info"})
    assert result.is_error
    assert "busy with `hf mf autopwn -k [hidden]`" in text(result)


@pytest.mark.parametrize(
    ("kind", "simulate"), [("ntag", "hf mfu sim -t 7"), ("mifare_classic_1k", "hf mf sim --1k -i")]
)
async def test_emulations_wait_and_tell_the_proxmark_to_stop(monkeypatch, tmp_path, kind, simulate):
    launched = []
    fake = FakeEngine()
    fake.launch = lambda command, limit_s, **options: launched.append((command, options["then"]))
    monkeypatch.setattr(cards, "engine", fake)
    monkeypatch.setattr(audit, "record", lambda **_: None)
    path = tmp_path / "card.bin"
    path.touch()
    start = {"action": "start", "file": str(path), "kind": kind}
    async with Client(app.mcp) as client:
        assert data(await client.call_tool("pm5_emulate", start))["running"]
    assert launched == [(simulate, "hw break")]


@pytest.mark.parametrize("module_support", [True, False])
async def test_flashing_a_device_that_cannot_be_checked_asks(monkeypatch, module_support):
    """The os does not ask otherwise, but here nothing says that it is a Proxmark5."""
    flashed = []
    monkeypatch.setattr(flashing, "RESTART", 0)
    monkeypatch.setattr(flashing.firmware, "check_flash", lambda parts, status: None)
    monkeypatch.setattr(flashing.firmware, "supports_module", lambda: module_support)
    monkeypatch.setattr(flashing.firmware, "flash", lambda _, parts: flashed.append(parts) or {})
    monkeypatch.setattr(flashing.status, "read", lambda _: {"versions_match": True})
    monkeypatch.setattr(audit, "record", lambda **_: None)
    for readable, answer, done in [(True, NO, 1), (False, NO, 1), (False, YES, 2)]:
        monkeypatch.setattr(
            flashing.status, "read_to_flash", lambda _, readable=readable: {"readable": readable}
        )
        user = User(answer)
        async with Client(app.mcp, elicitation_callback=user) as client:
            await client.call_tool("pm5_flash", {"parts": ["os"]})
        assert len(flashed) == done
        assert len(user.questions) == (not readable)
        assert all("only if it is a Proxmark5" in question for question in user.questions)
        assert all(
            ("does not support the battery module" in question) != module_support
            for question in user.questions
        )


@pytest.mark.parametrize("in_dfu", [True, False])
async def test_recovery_only_asks_when_it_is_possible(monkeypatch, tmp_path, in_dfu):
    monkeypatch.setattr(flashing.dfu, "find", lambda: {"in_dfu": in_dfu})
    monkeypatch.setattr(flashing.dfu, "recover", None)  # it must not get there
    monkeypatch.setattr(audit, "record", lambda **_: None)
    image = tmp_path / "x.bin"
    image.write_bytes(bytes.fromhex("0000002000000008") + bytes(0x5000))
    user = User(NO)
    async with Client(app.mcp, elicitation_callback=user) as client:
        result = await client.call_tool("pm5_dfu", {"action": "recover", "file": str(image)})
    assert result.is_error
    assert bool(user.questions) == in_dfu
    assert ("has not confirmed" if in_dfu else "not in DFU mode") in text(result)


async def test_a_silent_command_is_explained(monkeypatch):
    monkeypatch.setattr(commands, "engine", FakeEngine())
    async with Client(app.mcp, elicitation_callback=User(NO)) as client:
        answer = data(await client.call_tool("pm5_run", {"command": "hf 14a info"}))
    assert "antenna" in answer["note"]


async def test_errors_in_long_operations_are_readable(monkeypatch):
    def fail(engine):
        raise PM5Error("the reason")

    monkeypatch.setattr(flashing.firmware, "back_up", fail)
    async with Client(app.mcp) as client:
        result = await client.call_tool("pm5_firmware", {"action": "backup"})
    assert result.is_error
    assert "the reason" in text(result)
    assert "TaskGroup" not in text(result)


# --- Without a Proxmark ---


@pytest.mark.images
async def test_local_commands_work_without_the_proxmark(tmp_path):
    sample = config.REPO / "traces/lf_HID-proxCardII-05512-11432784-1.pm3"
    async with Client(without_device(tmp_path)) as client:
        await client.call_tool("pm5_run", {"command": f'data load -f "{sample}"'})
        # It uses what the previous call loaded
        found = data(await client.call_tool("pm5_run", {"command": "lf search -1"}))
        assert "H10301" in found["text"]
        result = await client.call_tool("pm5_run", {"command": "hf 14a info"})
    assert result.is_error
    assert "No Proxmark found" in text(result)


async def test_files_without_a_path_go_to_captures(tmp_path):
    root = tmp_path / "with space"
    home = tmp_path / "home"
    home.mkdir()
    workspace = {"PM5MCP_ROOT": str(root), "PM5MCP_CLIENT": str(config.CLIENT)}
    async with Client(server(home, PM5MCP_PORT="", PM5MCP_NO_USB="1", **workspace)) as client:
        shown = data(await client.call_tool("pm5_run", {"command": "prefs show"}))["text"]
    paths = re.findall(r"save path\.+ (.+)", shown)
    assert paths == [str((root / "captures").resolve())] * 3
    assert not list(home.rglob("preferences.json"))


async def test_the_map_shows_keys_only_if_asked(tmp_path):
    path = tmp_path / "card.bin"
    trailer = bytes.fromhex("4D3A99C351DD FF078069 A0A1A2A3A4A5")
    path.write_bytes((bytes(48) + trailer) * 16)
    async with Client(without_device(tmp_path)) as client:
        hidden = text(await client.call_tool("pm5_map", {"file": str(path)}))
        shown = text(await client.call_tool("pm5_map", {"file": str(path), "show_keys": True}))
        viewed = {"command": f"hf mf view -v -f {path}"}
        viewed_hidden = text(await client.call_tool("pm5_run", viewed))
        viewed_shown = text(await client.call_tool("pm5_run", viewed | {"show_keys": True}))
    for answer in (hidden, viewed_hidden):
        assert "4D 3A 99" not in answer
        assert "4D3A99" not in answer
    for answer in (shown, viewed_shown):
        assert "4D 3A 99 C3 51 DD" in answer


async def test_a_background_task_is_read_in_parts(tmp_path):
    async with Client(without_device(tmp_path)) as client:
        await client.call_tool("pm5_run", {"command": "analyse crc -d 3004", "background": True})
        for _ in range(50):
            task = data(await client.call_tool("pm5_task", {}))
            if task["done"]:
                break
        assert task["done"]
        assert "CRC" in task["text"]
        rest = data(await client.call_tool("pm5_task", {"since": task["until"]}))
    assert rest["text"] == ""
    assert rest["until"] == task["until"]


@pytest.mark.images
async def test_a_trace_in_a_folder_with_spaces(tmp_path):
    path = tmp_path / "with space" / "a b.trace"
    path.parent.mkdir()
    path.write_bytes((config.REPO / "traces/hf_14a_mfu.trace").read_bytes())
    arguments = {"file": str(path), "expected_pwd": "DAE55796", "expected_pack": "0000"}
    async with Client(server(tmp_path)) as client:
        trace = data(await client.call_tool("pm5_trace", arguments))
    assert "READBLOCK" in trace["text"]
    assert trace["summary"]["authentications"] == [
        {"accepted": True, "pwd_matches": True, "pack_matches": False}
    ]
    assert "DAE55796" not in json.dumps(trace)


class Antenna:
    """A card that hf search misses: `answers` maps each command to what it prints."""

    task = None

    def __init__(self, answers):
        self.answers = answers
        self.commands = []

    def run(self, command, *_, **__):
        self.commands.append(command)
        return Result(command, self.answers.get(command, ""), code=0, seconds=0.1)


@pytest.mark.parametrize(
    ("answers", "found"),
    [
        ({"hf 14a reader -@": "[+]  UID: 04 11 22 33 44 55 66"}, "ISO 14443-A tag"),
        ({"hf 14b reader -@": "[+]  UID: D0 02 11 22 33 44 55 66"}, "ISO 14443-B tag"),
        ({}, None),
    ],
    ids=["14a", "14b", "nothing"],
)
async def test_identify_polls_when_the_search_misses(monkeypatch, answers, found):
    info = {"hf 14a info": "[+]  UID: 04 11", "hf 14b info": "[+]  UID: D0 02"}
    antenna = Antenna(answers | info)
    monkeypatch.setattr(cards, "engine", antenna)
    async with Client(app.mcp) as client:
        answer = data(await client.call_tool("pm5_identify", {"band": "hf"}))["hf"]
    assert answer["found"] == found
    assert ("note" in answer) == bool(found)
    assert antenna.commands[0] == "hf search"


async def test_identify_does_not_poll_what_the_search_found(monkeypatch):
    antenna = Antenna({"hf search": "[+] Valid ISO 14443-A tag found"})
    monkeypatch.setattr(cards, "engine", antenna)
    async with Client(app.mcp) as client:
        answer = data(await client.call_tool("pm5_identify", {"band": "hf"}))["hf"]
    assert answer["found"] == "ISO 14443-A tag"
    assert antenna.commands == ["hf search"]
