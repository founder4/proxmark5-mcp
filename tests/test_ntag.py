import pytest

from pm5mcp import ntag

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
