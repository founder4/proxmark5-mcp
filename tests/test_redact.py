import pytest

from pm5mcp import config
from pm5mcp.redact import redact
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
        (
            "[=] 16 | 1747 | Brute force completed. Key found:          4D3A99C351DD |",
            "4D3A99C351DD",
        ),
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
