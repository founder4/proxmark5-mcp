import json
import re

import pytest

from pm5mcp import audit, ntag
from pm5mcp.session import Result

NTAG213 = "0004040201000F03"
NTAG215 = "0004040201001103"
NTAG216 = "0004040201001303"
ULTRALIGHT_EV1 = "0004030101000B03"


@pytest.mark.parametrize(
    ("version", "user_data", "delicate"),
    [
        (NTAG213, {4, 0x10, 0x27}, {0, 3, 0x28, 0x2B, 0x2C}),
        (NTAG215, {4, 0x81}, {3, 0x82}),
        (NTAG216, {4, 0xE1}, {3, 0xE2}),
        (ULTRALIGHT_EV1, {4, 0x0F}, {3, 0x10}),
    ],
)
def test_system_pages_by_model(version, user_data, delicate):
    pages = ntag.system_pages(bytes.fromhex(version))
    assert delicate <= pages
    assert not user_data & pages


@pytest.mark.parametrize("version", [None, b"", bytes(8), bytes.fromhex("0053040201000F03")])
def test_an_unknown_tag_gets_the_pages_of_every_model(version):
    """The last one answers like an NTAG213 but is not from NXP."""
    assert ntag.system_pages(version) == ntag.SYSTEM_PAGES


# --- Writing ---

CFG0, CFG1, PWD, PACK = 41, 42, 43, 44
FACTORY_PWD = "FFFFFFFF"


class Tag:
    """An NTAG213: from the page in AUTH0 on it asks for the password, which it never shows."""

    def __init__(self, **changes):
        self.pages = dict.fromkeys(range(45), "00000000") | {CFG0: "000000FF", PWD: FACTORY_PWD}
        self.refuses = changes.get("refuses", ())
        self.maker = changes.get("maker", "00 04")
        self.commands = []

    def run(self, command, limit_s):
        self.commands.append(command)
        page = re.search(r" -b (\d+)", command)
        if self.maker != "00 04" and page and int(page[1]) > 41 and "--force" not in command:
            text, code = "[!] block number to large. Max block is 41/0x29", -2
        else:
            text, code = self._answer(command)
        return Result(command, text, code=code, seconds=0.1)

    def _answer(self, command):
        if command == ntag.GET_VERSION_COMMAND:
            return f"[+] {self.maker} 04 02 01 00 0F 03 [ AA BB ]", 0
        if sent := re.fullmatch(r"hf 14a raw -sc 1B(\w{8})", command):
            pack = bytes.fromhex(self.pages[PACK][:4]).hex(" ").upper()
            return (f"[+] {pack} [ AA BB ]" if sent[1] == self.pages[PWD] else "[+] 00"), 0
        action, page, data, key = re.fullmatch(
            r"hf mfu (\w+) -b (\d+)(?: -d (\w+))?(?: --force)?(?: -k (\w+))?", command
        ).groups()
        page = int(page)
        if key and key != self.pages[PWD]:
            return "[!] Authentication failed", -1
        if action == "rdbl":
            shown = "00000000" if page in (PWD, PACK) else self.pages[page]
            row = bytes.fromhex(shown).hex(" ").upper()
            return f"[=] {page:02d}/0x{page:02X} | {row} | ....", 0
        if page in self.refuses or (page >= int(self.pages[CFG0][6:], 16) and not key):
            return "[-] Write ( fail )", -1
        self.pages[page] = data
        return "[+] Write ( ok )", 0


@pytest.fixture
def write(monkeypatch, tmp_path):
    monkeypatch.setattr(audit, "record", lambda **_: None)
    return lambda tag, pages, key="": ntag.write_pages(tag, pages, tmp_path / "before.json", key)


def test_protecting_a_tag_writes_the_password_before_turning_it_on(write):
    """In order of page, it would end up asking for the factory password, not for the new one."""
    tag = Tag()
    new = {CFG0: "00000004", CFG1: "80000000", PWD: "51243648", PACK: "9A7E0000"}
    result = write(tag, new)
    assert result["ok"]
    assert [page["page"] for page in result["pages"]] == [PWD, PACK, CFG0, CFG1]
    assert all(page["verified"] for page in result["pages"])
    assert {page: tag.pages[page] for page in new} == new
    assert "51243648" not in json.dumps(result)


def test_protecting_a_tag_from_another_maker(write):
    """The client does not know how many pages it has, and refuses the ones of the password."""
    tag = Tag(maker="0F FF")
    assert write(tag, {CFG0: "04000004", PWD: "51243648", PACK: "9A7E0000"})["ok"]
    assert (tag.pages[CFG0], tag.pages[PWD]) == ("04000004", "51243648")


def test_changing_the_password_of_a_protected_tag(write):
    tag = Tag()
    tag.pages |= {CFG0: "00000004", PWD: "11223344"}
    assert write(tag, {PWD: "51243648", PACK: "9A7E0000", 6: "01020304"}, "11223344")["ok"]
    assert (tag.pages[PWD], tag.pages[PACK], tag.pages[6]) == ("51243648", "9A7E0000", "01020304")


def test_a_password_and_pack_that_look_the_same_are_both_checked(write):
    tag = Tag(refuses=[PACK])
    result = write(tag, {PWD: "00000000", PACK: "00000000"})
    assert [page["verified"] for page in result["pages"]] == [True, False]


def test_a_pack_that_cannot_be_checked_is_not_called_right_or_wrong(write):
    result = write(Tag(), {PACK: "9A7E0000"})
    assert result["ok"]
    assert result["pages"][0]["verified"] is None
    assert write(Tag(), {PACK: "9A7E0000"}, FACTORY_PWD)["pages"][0]["verified"]


def test_a_password_that_was_not_written_is_not_tried(write):
    """The tag may count the wrong ones, and lock itself for good."""
    tag = Tag(refuses=[PWD])
    result = write(tag, {PWD: "51243648", CFG0: "00000004"})
    assert not result["ok"]
    assert result["not_written"] == [CFG0]
    assert not [command for command in tag.commands if "raw -sc 1B" in command]


def test_the_backup_does_not_pass_zeros_off_as_the_password(write, tmp_path):
    write(Tag(), {PWD: "51243648", 6: "01020304"})
    assert json.loads((tmp_path / "before.json").read_text()) == {"6": "00000000", "43": None}


def test_locks_are_written_last(write):
    result = write(Tag(), {2: "0000F000", 4: "01020304", 40: "FF0F0000", CFG0: "000000FF"})
    assert [page["page"] for page in result["pages"]] == [4, CFG0, 40, 2]
