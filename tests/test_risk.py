import pytest

from pm5mcp import catalog, options, risk
from pm5mcp.risk_rules import BLOCK_WRITES, BLOCKED, BY_NAME, OVERRIDES, VERBS

# Commands that the client of 2026-12-22 does not have yet: it also has to pass these tests
NEWER = {
    *("emv complete", "emv extauth", "hf gp auth", "hf mf gdmload", "smart ccid"),
    *("hf protectimus otp", "hf protectimus settime", "hf protectimus timetravel"),
}

pytestmark = pytest.mark.client


def evaluate(line):
    return risk.evaluate(*catalog.resolve(line))


LEVELS = {
    "local": [
        "trace list -t 14a",
        "hf mf wrbl -h",
        "script run -h",
        "lf t55xx config",
    ],
    "read": [
        "hw version",
        "hf 14a info",
        "lf t55xx detect",
        "pm5 factory",
        "pm5 bwm name",
        "pm5 bwm ble pairing",
        "mem info",
        "hf 14a raw -sc 3004",
        "hf 14a apdu -s -d 00A4040007A0000002471001",
        "hf 14a apdu -sm 00A40400 -d A000",
        "hf 14a apdu -s -d 80CA9F1700",
        "hf 14a raw --topaz -c 0108",
    ],
    "emulate": ["hf mfu sim -t 7"],
    "write": [
        "lf hid clone -r 2006",
        "mad write --aid 1234",
        "hf mfu restore -f x",
        "hf mfu wrbl -b 6 -d 00000000",
        "hf mf wrbl --blk 4 -k FFFFFFFFFFFF -d 00",
        "hf mf wrbl --blk 131 -d 00",
        "hf 14a raw -sc -t 1000 A20411223344",
        "hf iclass wrbl --blk 7 -d 00",
        "lf t55xx write -b 3 -d 11223344",
        "lf em 4x05 write -a 5 -d 11223344",
    ],
    "irreversible": [
        "mem wipe",
        # they can leave a Proxmark without a cable out of reach, or open to anybody
        "pm5 bwm wifi off",
        "pm5 bwm ble off",
        "pm5 bwm ble forget --all",
        "pm5 bwm ble pairing --off",
        "pm5 bwm ble pairing -k 482913",
        "pm5 bwm name --set x",
        "mem info -sw",
        "script run x",
        "script run x -h",
        "emv exec",
        "pm5 factory --load x",
        "hf mf gen3freeze",
        "hf mf restore",
        "hf mf gdmsetcfg --cl2 on",  # it can seal the card: upstream PR #4172
        "hf mf wipe",
        "hf mf cwipe",
        "hf 15 wipe",
        "lf t55xx wipe",
        "mem spiffs format",
        "lf t55xx restore -f x",
        "lf em 4x05 restore -f x",
        "hf mfdes clearrecfile --aid 123456 --fid 01",
        "hf ntag424 setconfig",
        "hf mfu restore -f x -se",
        # blocks with locks, keys, counters or configuration
        "hf mfu wrbl -b 2 -d 00000000",
        "hf mfu wrbl --block 0x29 -d 00000000",
        "hf mfu wrbl -b41 -d 00000000",
        "hf mfu wrbl --block=41 -d 00000000",
        "hf mfu wrbl -b 45 -d 00000000",
        "hf mfu wrbl -b 258 -d 00000000",
        "hf mf wrbl --blk 0 -d 00",
        "hf mf wrbl --blk 7 -d 00",
        "hf mf wrbl --blk 7 -h",
        "hf mf wrbl --blk 143 -d 00",
        "hf iclass wrbl --blk 1 -d 00",
        "lf t55xx write -b 0 -d 11223344",
        # blocks that are missing, repeated, or safe but with the checks off
        "hf mfu wrbl -d 00000000",
        "hf mfu wrbl -b 6 -b 2 -d 00000000",
        "hf mf wrbl --blk 4 --forc -d 00",
        "hf 14b wrbl --sb -d 00000000",
        "lf t55xx write -b 3 -d 11223344 -t",
        "lf em 4x05 write -a 5 -d 11223344 --po",
        # raw commands that are not a known read
        "hf 14a raw -sc E0",
        "hf 14a raw -sc A20211223344",
        "hf 14a raw -sc A2 02 11 22 33 44",
        "hf 14a raw -sc A 2 0 2 1 1 2 2",
        "hf 14a raw -sc -t 3030 A20211223344",
        "hf 14a apdu -d 80E40000",
        # with these classes, or in a Topaz, the same codes do something else
        "hf 14a apdu -s -d 90CA0000050102030F2100",
        "hf 14a apdu -s -d 90CB000008010003EEEE20000000",
        "hf 14a apdu -sm 90CA0000 -d 0102030F21",
        "hf 14a raw --topaz -c 1B0E0102030405060708",
        "hf 14a raw --topa -c 1B0E0102030405060708",
        "hf 14a apdu -m 80E40000 -d 00A4040000",
        # the client accepts abbreviated and grouped options
        "pm5 factory --loa x",
        "pm5 factory --load=x",
        "pm5 factory --load -h",
        "lf t55xx detect -p 11223344",
        "lf t55xx detect --pw 11223344",
        "lf t55xx detect -1p 11223344",
        "lf t55xx dump -o",
    ],
    "blocked": [
        "quit",
        "quit -h",
        "ws",
        "mqtt send",
        "pm5 bwm upgrade -f x",
        "hf 15 sniff",
        "hf iclass sniff",
    ],
}


@pytest.mark.parametrize(
    ("line", "expected"), [(line, level) for level, lines in LEVELS.items() for line in lines]
)
def test_levels(line, expected):
    assert evaluate(line).level == expected


def test_the_unknown_asks_for_confirmation():
    found = risk.risk_by_name(catalog.Command("hf invented do", "", offline=False))
    assert found.needs_confirmation
    assert found.reason == risk.UNCLASSIFIED


def test_only_raw_commands_are_left_unclassified():
    pending = {
        command.name
        for command in catalog.load().values()
        if risk.risk_by_name(command).reason == risk.UNCLASSIFIED
    }
    assert all(name.endswith("raw") or name == "pm5 icsd brute" for name in pending), pending


@pytest.mark.parametrize(
    "line", ["hf mfu dump -k 11223344", "hf 14a raw -sc 1B11223344"], ids=["option", "raw"]
)
def test_passwords_warn_about_the_attempt_limit(line):
    assert "AUTHLIM" in evaluate(line).reason


@pytest.mark.parametrize("name", ["lf em 4x50 brute", "lf em 4x50 chk", "lf hitag crack2"])
def test_commands_that_ignore_usb_warn_about_the_button(name):
    """The firmware only looks at the button in these loops: upstream issue #851."""
    assert "button" in evaluate(name).reason


def test_an_emulation_that_does_not_wait_is_explained():
    assert "without -i" in evaluate("hf mf sim --1k").reason


# --- The tables themselves ---


def test_there_are_no_rules_for_commands_that_do_not_exist():
    named = {name for commands in BY_NAME.values() for name in commands}
    assert not (named | set(BLOCKED) | set(risk.RULES)) - set(catalog.load()) - NEWER


def test_erasing_a_card_always_asks():
    wipes = [c for name, c in catalog.load().items() if name.endswith("wipe")]
    assert wipes
    assert all(risk.risk_by_name(command).needs_confirmation for command in wipes)


def test_no_verb_has_two_levels():
    verbs = [verb for group in VERBS.values() for verb in group]
    assert len(verbs) == len(set(verbs))


def test_the_options_of_the_block_rules_exist():
    """If a new version of the client renames one, the rule would stop seeing the block."""
    in_use = set()
    for name, user_blocks in BLOCK_WRITES.items():
        accepted = options.accepted_options(catalog.load()[name].help).values()
        main_names = {option.main_name for option in accepted}
        assert user_blocks.option in main_names, name
        in_use |= main_names
    assert set(OVERRIDES) <= in_use
