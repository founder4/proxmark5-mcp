import json

import pytest

from pm5mcp.cardmap import draw
from pm5mcp.errors import PM5Error

KEY_A = "4D 3A 99 C3 51 DD"
KEY_B = "A0 A1 A2 A3 A4 A5"
FF = "FF FF FF FF FF FF"
ZEROS = "00 00 00 00 00 00"
FACTORY = "FF 07 80 69"  # everything with either key, and key B can be read
OWN = "F0 F7 80 61"  # read with either key, write with B
NEVER = "00 F0 FF 00"  # no key reads the blocks


def dump(path, *trailers, blocks=None):
    """A 1K card: these trailers, and the rest as the client leaves what it could not read."""
    data = [bytes(16)] * 64
    for sector, trailer in enumerate(trailers):
        data[sector * 4 + 3] = bytes.fromhex(trailer)
    for number, block in (blocks or {}).items():
        data[number] = bytes.fromhex(block)
    path.write_bytes(b"".join(data))
    return path


def rows(drawn):
    """The cells of each block or page, without the sector. Drawn ranges are expanded."""
    header, _, *lines = [
        [cell.strip() for cell in line.split("|")] for line in drawn["table"].split("\n")
    ]
    start = 1 if header[0] == "sec" else 0
    found = {}
    for line in lines:
        first, _, last = line[start].partition("-")
        for number in range(int(first), int(last or first) + 1):
            found[str(number)] = line[start + 1 :]
    return found


def test_what_the_client_filled_in_is_missing(tmp_path):
    drawn = draw(dump(tmp_path / "a.bin", f"{KEY_A} {OWN} {KEY_B}"))
    assert drawn["blocks"] == {"total": 64, "read": 4, "missing": 60}
    assert drawn["keys"] == {"known": 2, "missing": 30}
    assert rows(drawn)["1"][1:] == ["AB", "B", "empty"]
    assert rows(drawn)["4"][:3] == [" ".join(["??"] * 16), "?", "?"]


@pytest.mark.parametrize(
    ("trailer", "keys"),
    [
        (f"{KEY_A} {OWN} {FF}", "key A known, key B default?"),
        (f"{KEY_A} {FACTORY} {FF}", "key A known, key B default"),
        (f"{FF} {OWN} {KEY_B}", "key A default, key B known"),
        (f"{ZEROS} {OWN} {KEY_B}", "key A missing, key B known"),
    ],
)
def test_the_state_of_the_keys(tmp_path, trailer, keys):
    assert rows(draw(dump(tmp_path / "a.bin", trailer)))["3"][-1] == keys


def test_keys_are_hidden_unless_asked_for(tmp_path):
    path = dump(tmp_path / "a.bin", f"{KEY_A} {OWN} {KEY_B}")
    hidden, shown = json.dumps(draw(path)), draw(path, show_keys=True)["table"]
    assert KEY_A not in hidden
    assert KEY_B not in hidden
    assert f"{KEY_A} {OWN} {KEY_B}" in shown


def test_key_b_does_not_open_anything_if_it_can_be_read(tmp_path):
    drawn = draw(dump(tmp_path / "a.bin", f"{FF} {FACTORY} {FF}"))
    assert rows(drawn)["1"][1:3] == ["A", "A"]


def test_blocks_that_no_key_can_read(tmp_path):
    drawn = draw(dump(tmp_path / "a.bin", f"{KEY_A} {NEVER} {KEY_B}"))
    assert rows(drawn)["0"] == [" ".join(["??"] * 16), "-", "-", "no key can read it"]


def test_value_blocks(tmp_path):
    value = "E8 03 00 00 17 FC FF FF E8 03 00 00 04 FB 04 FB"
    drawn = draw(dump(tmp_path / "a.bin", f"{KEY_A} {OWN} {KEY_B}", blocks={1: value}))
    assert rows(drawn)["1"][-1] == "value 1000"


def test_a_key_file(tmp_path):
    path = tmp_path / "key.bin"
    path.write_bytes(bytes.fromhex(KEY_A) + b"\xff" * (192 - 6))
    drawn = draw(path)
    assert drawn["blocks"]["read"] == 0
    assert drawn["keys"] == {"known": 1, "default?": 31}


def test_a_4k_card(tmp_path):
    path = tmp_path / "4k.bin"
    path.write_bytes((bytes(48) + bytes.fromhex(FF + FACTORY + FF)) * 64)
    last = draw(path)["table"].split("\n")[-1].split(" | ")
    assert [last[0].strip(), last[1].strip()] == ["39", "255"]


def test_a_partial_flipper_file(tmp_path):
    path = tmp_path / "a.nfc"
    unread = " ".join(["??"] * 16)
    lines = [f"Block {number}: {unread}" for number in range(64)]
    lines[3] = f"Block 3: {KEY_A} {OWN} ?? ?? ?? ?? ?? ??"
    path.write_text("Device type: Mifare Classic\n" + "\n".join(lines))
    drawn = draw(path)
    assert drawn["keys"] == {"known": 1, "missing": 31}
    assert drawn["blocks"]["missing"] == 63


# --- NTAG ---

NTAG213 = bytes.fromhex("0004040201000F03")


def ntag(path, pages=45, **changes):
    data = [bytes(4)] * 45
    data[2] = bytes.fromhex("4448C6F7")
    data[41], data[42] = bytes.fromhex("07000008"), bytes.fromhex("80050000")
    for page, content in changes.items():
        data[int(page[1:])] = bytes.fromhex(content)
    path.write_bytes(NTAG213 + bytes(48) + b"".join(data[:pages]))
    return path


def test_locks_and_password_of_an_ntag(tmp_path):
    drawn = draw(ntag(tmp_path / "a.bin"))
    table = rows(drawn)
    assert drawn["card"] == "NTAG213"
    assert table["5"][1:3] == ["-", "-"]
    assert table["6"][1:3] == ["yes", "-"]
    assert table["11"][1:3] == ["-", "read+write"]
    assert "page 8" in table["41"][-1]
    assert "unlimited" in table["42"][-1]
    assert "not in the file" in table["43"][-1]


def test_dynamic_locks(tmp_path):
    table = rows(draw(ntag(tmp_path / "a.bin", p40="02000000")))
    assert table["16"][1] == "-"
    assert table["18"][1] == "yes"
    assert table["20"][1] == "-"


def test_a_partial_ntag(tmp_path):
    drawn = draw(ntag(tmp_path / "a.bin", pages=8))
    assert drawn["pages"] == {"total": 45, "read": 8, "missing": 37}
    assert rows(drawn)["8"][2] == "?"


def test_the_password_is_hidden_unless_asked_for(tmp_path):
    path = ntag(tmp_path / "a.bin", p43="01020304", p44="AABB0000")
    assert rows(draw(path))["43"][0] == "** ** ** **"
    assert rows(draw(path))["44"][0] == "** ** 00 00"
    assert rows(draw(path, show_keys=True))["43"][0] == "01 02 03 04"


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("a.bin", b"hello"),
        ("a.bin", bytes(56 + 4 * 30)),
        ("a.json", b"{"),
        ("a.json", b"[]"),
        ("a.json", b'{"FileType": "15693 v4", "blocks": {}}'),
        ("a.nfc", b"Device type: FeliCa"),
        ("a.nfc", b"Block 0: 01 02 03"),
    ],
)
def test_files_it_cannot_draw(tmp_path, name, content):
    path = tmp_path / name
    path.write_bytes(content)
    with pytest.raises(PM5Error):
        draw(path)


ONLY_B = "0F 00 FF 69"  # only key B reads the blocks, and it is never shown


@pytest.mark.parametrize(
    ("key_b", "blocks", "data", "note"),
    [
        (KEY_B, {"read": 4}, "00", "empty"),
        (ZEROS, {"read": 1}, "??", ""),
        (FF, {"read": 1, "doubtful": 3}, "00", "empty, or not read"),
    ],
    ids=["known", "missing", "doubtful"],
)
def test_blocks_only_key_b_reads(tmp_path, key_b, blocks, data, note):
    """If that key is not known, the zeros may be what the client writes for want of the data."""
    drawn = draw(dump(tmp_path / "a.bin", f"{KEY_A} {ONLY_B} {key_b}"))
    assert {name: drawn["blocks"].get(name) for name in blocks} == blocks
    assert sum(drawn["blocks"].values()) == 2 * drawn["blocks"]["total"]
    row = rows(drawn)["1"]
    assert row[0].startswith(data)
    assert row[1] == "B"
    assert row[3].startswith(note)
