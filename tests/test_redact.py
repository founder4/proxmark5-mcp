import pytest

from pm5mcp import config
from pm5mcp.redact import redact
from pm5mcp.session import run_offline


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
    ],
)
def test_it_leaves_the_rest_alone(line):
    assert redact(line) == (line, 0)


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
