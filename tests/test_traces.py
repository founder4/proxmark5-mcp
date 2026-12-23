import json
import struct

import pytest

from pm5mcp import config, traces
from pm5mcp.errors import PM5Error

TRACE = config.REPO / "traces/hf_14a_mfu.trace"
ACK, NAK = b"\x0a", b"\x00"


def frame(data, *, from_tag=False, crc=True):
    data += traces.crc_a(data) if crc else b""
    direction = 0x8000 if from_tag else 0
    return struct.pack("<IHH", 0, 0, len(data) | direction) + data + bytes((len(data) + 7) // 8)


def test_crc_a():
    assert traces.crc_a(bytes.fromhex("3004")) == bytes.fromhex("26EE")


@pytest.mark.skipif(not TRACE.exists(), reason="the traces of the Proxmark3 repository are needed")
@pytest.mark.parametrize(
    ("pwd", "pack", "matches"), [("DAE55796", "ABDA", True), ("00000000", "0000", False)]
)
def test_a_real_conversation(pwd, pack, matches):
    summary = traces.summarize_ntag(
        traces.read(TRACE), pwd=bytes.fromhex(pwd), pack=bytes.fromhex(pack)
    )
    assert summary["uid"] == ["04A81D12DE5F80"]
    assert summary["authentications"] == [
        {"accepted": True, "pwd_matches": matches, "pack_matches": matches}
    ]
    assert "DAE55796" not in json.dumps(summary)


def test_writes_hide_the_password_page(tmp_path):
    path = tmp_path / "x.trace"
    path.write_bytes(
        frame(bytes.fromhex("A20801020304"))
        + frame(ACK, from_tag=True, crc=False)
        + frame(bytes.fromhex("A22B0A0B0C0D"))
        + frame(NAK, from_tag=True, crc=False)
    )
    assert traces.summarize_ntag(traces.read(path))["writes"] == [
        {"page": 8, "data": "01020304", "accepted": True},
        {"page": 43, "data": "[hidden]", "accepted": False},
    ]


def test_a_truncated_trace_is_rejected(tmp_path):
    path = tmp_path / "x.trace"
    path.write_bytes(frame(bytes.fromhex("A20801020304"))[:12])
    with pytest.raises(PM5Error, match="truncated"):
        traces.read(path)


EV1 = bytes.fromhex("0004030101000B03")
NTAG213 = bytes.fromhex("0004040201000F03")


@pytest.mark.parametrize(
    ("version", "pages", "hidden"),
    [
        (EV1, [6, 18, 19], [18, 19]),
        (NTAG213, [18, 19, 43, 44], [43, 44]),
        # It does not say its model, but it has more pages than an EV1
        (None, [18, 43], [43]),
        (None, [18], [18]),
        (None, [44, 45, 46, 47], [44, 45, 46, 47]),
    ],
)
def test_the_secret_pages_depend_on_the_model(tmp_path, version, pages, hidden):
    path = tmp_path / "x.trace"
    asked = frame(b"\x60") + frame(version, from_tag=True) if version else b""
    path.write_bytes(asked + b"".join(frame(bytes([0xA2, page, 1, 2, 3, 4])) for page in pages))
    writes = traces.summarize_ntag(traces.read(path))["writes"]
    assert [write["page"] for write in writes if write["data"] == "[hidden]"] == hidden
