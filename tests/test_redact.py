import pytest

from pm5mcp import config
from pm5mcp.redact import redact, redact_command
from pm5mcp.session import run_offline

TRAILER = "[=]    0 |   3 | 4D 3A 99 C3 51 DD FF 07 80 69 A0 A1 A2 A3 A4 A5 | M:..Q......i...."


@pytest.mark.parametrize(
    ("line", "secret"),
    [
        ("[+]  000 | 003 | FFFFFFFFFFFF | D | A0A1A2A3A4A5 | D ", "FFFFFFFFFFFF"),
        ("[+]  000 | 003 | FFFFFFFFFFFF | D | A0A1A2A3A4A5 | D ", "A0A1A2A3A4A5"),
        ("[+] found valid key [ 4D3A99C351DD ]", "4D3A99C351DD"),
        ("[+] target sector 0 key type A -- found valid key [ 4D3A99C351DD ]", "4D3A99C351DD"),
        ("[=] AES key............ 00112233445566778899AABBCCDDEEFF", "00112233445566778899AABB"),
        ("[=] Using pwd... AABBCCDD", "AABBCCDD"),
        ("[=]   Password: 51 24 36 48", "51 24 36 48"),
        ("[=] Pairing............. required, passkey 482913", "482913"),
        ("hf mfu dump -k AABBCCDD --pwd 01020304", "01020304"),
        ("hf mfu dump -k AABBCCDD --pwd 01020304", "AABBCCDD"),
        ("hf mf fchk --1k -k ffffffffffff -k a0a1a2a3a4a5", "ffffffffffff"),
        ("hf mf fchk --1k -k ffffffffffff -k a0a1a2a3a4a5", "a0a1a2a3a4a5"),
        ("pm5 bwm ble pairing --on -k 482913", "482913"),
        ("pm5 bwm ble pairing --on --key 482913", "482913"),
        ("pm5 bwm ble pairing --on --ke=482913", "482913"),
        ("pm5 bwm wifi on --ssid Home --pwd correct-horse", "correct-horse"),
        ("pm5 bwm wifi on --ssid Home --pw=correct-horse --udp", "correct-horse"),
        ('pm5 bwm wifi on --pwd "correct horse" --ssid Home', "correct horse"),
        ("pm5 bwm wifi on --ssid Home --pwd 'correct horse'", "correct horse"),
        ("lf t55xx write -b 1 -d 00000000 -p 51243648", "51243648"),
        ("lf t55xx detect -1p 51243648", "51243648"),
        ("hf mf rdbl --blk 0 -bk A0A1A2A3A4A5", "A0A1A2A3A4A5"),
        ("hf mf csetblk --blk 3 -d 4D3A99C351DDFF078069A0A1A2A3A4A5", "4D3A99C351DD"),
        ("hf mf csetblk --blk 3 -d 4D3A99C351DDFF078069A0A1A2A3A4A5", "A0A1A2A3A4A5"),
        ("[=]   PWD  [43/0x2B]: 51243648 ( cannot be read )", "51243648"),
        ("[=]   PACK [44/0x2C]: 9A7E     ( cannot be read )", "9A7E"),
        (
            "[=] 16 | 1747 | Brute force completed. Key found:          4D3A99C351DD |",
            "4D3A99C351DD",
        ),
        ("[=] Sector  2 keyA = 4D3A99C351DD", "4D3A99C351DD"),  # fm11rf08s_recovery.py
        (TRAILER, "4D 3A 99 C3 51 DD"),
        (TRAILER, "A0 A1 A2 A3 A4 A5"),
        (TRAILER, "M:..Q."),
    ],
)
def test_it_hides_keys(line, secret):
    text, hidden = redact(line)
    assert secret not in text
    assert hidden >= 1


@pytest.mark.parametrize(
    "line",
    [
        "[+]  UID: 04 A8 1D 12 DE 5F 80",
        "[+] ATQA: 00 44",
        "[#]   Memory size............. 2.00 MB ( 32 pages * 64 KB )",
        "[#]   Mifare... 0 keys - dict_mf.bin",
        "[+] 13.56 MHz............. 39.25 V",
        "[=]  04/0x04 | 01 02 03 04 | ....",
        "Block data (4 or 16 hex bytes)",
        # Block 4 is data, and what is in block 3 of the other are not access bits
        "[=]    1 |   4 | 4D 3A 99 C3 51 DD FF 07 80 69 A0 A1 A2 A3 A4 A5 | M:..Q......i....",
        "[=]    0 |   3 | 4D 3A 99 C3 51 DD 00 00 00 00 A0 A1 A2 A3 A4 A5 | M:..Q...........",
        "hf mf wrbl --blk 4 -d 00112233445566778899AABBCCDDEEFF",
        "| 100 | 200 | Rdr |A2  2B  51  24  36  48  AB  CD | ok | WRITEBLOCK(43)",
        "[+]  07 | 51243648 | Q$6H",
        "[+] Found keys have been dumped to `hf-mf-11223344-key.bin`",
    ],
)
def test_it_leaves_the_rest_alone(line):
    assert redact(line) == (line, 0)


def test_it_keeps_the_access_bits_of_a_sector():
    assert redact(TRAILER) == ("[=]    0 |   3 | [hidden] FF 07 80 69 [hidden] |", 2)


@pytest.mark.client
@pytest.mark.images
def test_it_hides_the_password_and_pack_of_a_real_trace():
    trace = config.REPO / "traces/hf_14a_mfu.trace"
    raw = run_offline(f"trace load -f {trace}", "trace list -1 -t 14a -c")
    assert "PWD-AUTH: DAE55796" in raw
    assert "|AB  DA" in raw

    text, _ = redact(raw)
    assert not [secret for secret in ("DAE55796", "DA  E5  57  96", "|AB  DA") if secret in text]
    assert "READBLOCK(4)" in text
    assert "A8  1D" in text


def ntag_dump(last_page, rows):
    head = f"[=] Max data page... {last_page} ( {(last_page + 1) * 4} bytes )\n"
    lines = [f"[=] {page:3d}/0x{page:02X} | {data} | ? | ...." for page, data in rows]
    return head + "\n".join(lines)


def test_it_hides_the_password_and_pack_pages_of_an_ntag213_dump():
    rows = [(42, "80 05 00 00"), (43, "51 24 36 48"), (44, "9A 7E 00 00")]
    text, hidden = redact(ntag_dump(44, rows))
    assert "51 24 36 48" not in text
    assert "9A 7E" not in text
    assert "80 05 00 00" in text
    assert "[=]  43/0x2B | [hidden] | ? | [hidden]" in text
    assert hidden == 2


def test_it_hides_the_key_pages_of_an_ultralight_c_dump():
    rows = [(43, "01 00 00 00"), *[(page, "49 45 4D 4B") for page in range(44, 48)]]
    text, hidden = redact(ntag_dump(47, rows))
    assert "49 45 4D 4B" not in text
    assert "01 00 00 00" in text
    assert hidden == 4


def test_a_partial_dump_keeps_its_pages():
    dump = ntag_dump(3, [(2, "44 48 00 00"), (3, "E1 10 12 00")])
    assert redact(dump) == (dump, 0)


@pytest.mark.client
@pytest.mark.parametrize(
    ("command", "content", "secrets"),
    [
        ("hf mfu pwdgen -u 11223344556677", b"", ["1A5044B6", "003B"]),
        ("hf mfu keygen -u 11223344556677", b"", ["40 42 44 46", "5F 23 8B EB", "97 BD 25 E9"]),
        (
            "hf iclass view -f",
            bytes(8)
            + bytes.fromhex("12FFFFFF7F1FFF3C FEFFFFFFFFFFFFFF AEA684A6DAB23278 0102030405060708")
            + bytes(112),
            ["AE A6 84 A6", "01 02 03 04"],
        ),
        (
            "lf t55xx view -f",
            bytes.fromhex("00148050") + bytes(24) + bytes.fromhex("51243648") + bytes(16),
            ["51243648", "Q$6H"],
        ),
    ],
    ids=["pwdgen", "keygen", "iclass", "t55xx"],
)
def test_it_hides_what_the_client_really_prints(tmp_path, command, content, secrets):
    if content:
        path = tmp_path / "card.bin"
        path.write_bytes(content)
        command += f" {path}"
    raw = run_offline(command)
    assert all(secret in raw for secret in secrets)
    text, hidden = redact(raw)
    assert not [secret for secret in secrets if secret in text]
    assert hidden


def test_block_7_of_a_t55xx_is_data_unless_it_asks_for_a_password():
    rows = "[+] blk | hex data | ascii\n[+]  00 | 00148040 | ...@\n[+]  07 | 51243648 | Q$6H"
    assert redact(rows) == (rows, 0)


def test_the_secret_pages_of_a_trace_are_hidden_when_written():
    row = "| Rdr |A2  2B  51  24  36  48  AB  CD |"
    assert redact(row, {43}) == ("| Rdr |A2  2B  [hidden]  AB  CD |", 1)


@pytest.mark.parametrize(
    "command",
    [
        "hf mfu wrbl -b 43 -d 51243648",
        "hf mfu wrbl -b 43 --data=51243648",
        "hf mfu wrbl -b43 -d51243648",
        "hf 14a raw -sc A22B51243648",
        "hf 14a raw -sc A2 2B 51 24 36 48",
    ],
)
def test_the_log_keeps_no_data_of_delicate_commands(command):
    logged = redact_command(command, hide_data=True)
    assert "51243648" not in logged
    assert "36 48" not in logged
    assert logged.startswith(command[:8])


def test_the_log_keeps_the_data_of_the_rest():
    command = "hf mfu wrbl -b 6 -d 01020304"
    assert redact_command(command, hide_data=False) == command


@pytest.mark.parametrize(
    ("version", "hidden"), [("0F FF 04 02 01 00 0F 03", True), ("00 00 00 00 00 00 00 00", False)]
)
def test_the_password_that_the_client_puts_in_the_wrong_pages(version, hidden):
    """It does so in the dump of a tag from another maker. An NTAG203 has 42 pages, and none."""
    rows = "[=]  39/0x27 | 01 02 03 04 | ? | ....\n[=]  40/0x28 | 51 24 36 48 | ? | Q$6H\n"
    header = f"[=] Version..... {version}\n[=] Max data page... 41 ( 168 bytes )\n"
    text, _ = redact(header + rows + "[=]  41/0x29 | 9A 7E 00 FF | ? | ....")
    assert "01 02 03 04" in text
    assert ("51 24 36 48" not in text) == ("9A 7E" not in text) == ("Q$6H" not in text) == hidden
