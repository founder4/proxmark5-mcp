import os
import re

import pytest

from pm5mcp import catalog, config, firmware, ntag, options
from pm5mcp.errors import InvalidCommandError, PM5Error
from pm5mcp.risk import RULES
from pm5mcp.tools import cards, sniffing

pytestmark = pytest.mark.client


def test_it_includes_the_first_command_of_each_group():
    commands = catalog.load()
    assert len(commands) > 1100
    assert {"smart upgrade", "pm5 bwm charge", "trace clear", "hf 14a list"} <= set(commands)
    assert all(c.help for c in commands.values() if not c.name.endswith("help"))


@pytest.mark.parametrize(
    "line",
    [
        "",
        "hf",
        "nothing at all",
        "hf mf wr --blk 3",
        "hw ver",
        "HW VERSION",
        "hw version; quit",
        "hw version\nquit",
        "hf mf 'x",
        'hf mfu rdbl -b 4 "a\' --x"',
        'hf mf info "a\\ b"',
        'hf mf info a"b"',
    ],
)
def test_it_rejects_abbreviations_and_chains(line):
    with pytest.raises(InvalidCommandError):
        catalog.resolve(line)


def test_search():
    assert catalog.search("sniff 14a")[0].name == "hf 14a sniff"


def test_a_missing_client_is_explained(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CLIENT", tmp_path / "proxmark3")
    with pytest.raises(PM5Error, match="PM5MCP_CLIENT"):
        catalog.load()


def test_a_client_built_again_is_asked_again(tmp_path, monkeypatch):
    """Even if it happens outside, with the server running."""
    client = tmp_path / "proxmark3"
    client.touch()
    answers = iter([{"old": {}}, {"new": {}}])
    monkeypatch.setattr(config, "CLIENT", client)
    monkeypatch.setattr(config, "CATALOG", tmp_path / "commands.json")
    monkeypatch.setattr(
        catalog,
        "generate",
        lambda: {name: {"summary": "", "offline": True} for name in next(answers)},
    )
    assert list(catalog.load()) == list(catalog.load()) == ["old"]
    os.utime(client, ns=(1, 1))
    assert list(catalog.load()) == ["new"]


def test_an_option_with_a_plus_sign():
    accepted = options.accepted_options(catalog.load()["hf mf gload"].help)
    assert accepted["1k+"] == options.Option("1k+", takes_value=False)


def test_the_options_in_the_help_are_understood():
    """The usage line and the "options" section have to match for almost every command."""
    odd = []
    for command in catalog.load().values():
        usage = re.search(r"^usage:\n((?:.+\n?)*)", command.help, re.M)
        if not usage:
            continue
        short = {letter for group in re.findall(r"\[-(\w+)\]", usage[1]) for letter in group}
        long = set(re.findall(r"--([\w-]+)", usage[1]))
        if (short | long) - set(options.accepted_options(command.help)):
            odd.append(command.name)
    assert len(odd) <= 3
    assert not set(odd) & set(RULES)


TOOL_COMMANDS = [
    *(dump.command for dump in cards.DUMPS.values()),
    *(command for emulation in cards.EMULATIONS.values() for command in emulation),
    *(command for poll, info, _ in cards.POLLS for command in (poll, info)),
    *(sniff.command for sniff in sniffing.SNIFFS.values()),
    *(command for command, _ in firmware.UPGRADES.values()),
    ntag.GET_VERSION_COMMAND,
    f"hf mfu rdbl -b 4 {ntag.ANY_PAGE} -k 11223344",
    f"hf mfu wrbl -b 4 -d 00000000 {ntag.ANY_PAGE} -k 11223344",
    'trace save -f "x"',
    'mem dump -f "x"',
    "hw break",
]


@pytest.mark.parametrize("line", TOOL_COMMANDS)
def test_the_client_has_what_the_tools_use(line):
    """A new version of the client may rename a command or an option."""
    command, args = catalog.resolve(line)
    assert options.parse(command, args) is not None
