# SPDX-License-Identifier: GPL-3.0-or-later
"""Masks keys and passwords in the client's output before it goes back to the agent.

It works by patterns: it covers the client's known formats, not every possible one. Files saved to
disk are always complete.
"""

from __future__ import annotations

import re
from collections.abc import Collection

from .cardmap import BLOCK, KEY, LAYOUTS, Access, is_trailer, overwritten_pages

MASK = "[hidden]"

# The group `secret` is what gets masked
PATTERNS = [
    # | 000 | 003 | FFFFFFFFFFFF | D | FFFFFFFFFFFF | D |   (MIFARE Classic key table)
    re.compile(r"(?<=\| )(?P<secret>[0-9A-Fa-f]{12})(?= \|)"),
    # Key A.... FFFFFFFFFFFF / found valid key [ FFFFFFFFFFFF ] / AES key........ 76F9...
    re.compile(
        r"(?i)\b(?:keys?|k_?enc|kmac|csn key|credit|debit|master|diversified)\b"
        r"[^\n0-9A-Fa-f|]{0,24}?(?:type [ab]\b\W{0,6})?(?:[ab]\b[^\n0-9A-Za-z]{0,24})?[\[\s.:=]*"
        r"(?P<secret>(?:0x)?[0-9A-Fa-f]{2}(?:[ :]?[0-9A-Fa-f]{2}){3,31})\b"
    ),
    # PWD / password / PACK / PWD-AUTH KEY: 0x...
    re.compile(
        r"(?i)\b(?:pwd(?:-auth(?: key)?)?|password|passwd|pack|pwd_auth)\b[^\n0-9A-Fa-f]{0,24}"
        r"(?P<secret>(?:0x)?[0-9A-Fa-f]{2}(?:[ :]?[0-9A-Fa-f]{2}){1,15})\b"
    ),
    # Those given to a command: hf mf fchk -k FFFFFFFFFFFF, lf t55xx read -b 1 -p 51243648
    re.compile(r"(?<!\S)-\w*?k[ =]*(?P<secret>[0-9A-Fa-f]{6,})\b"),
    re.compile(r"(?<!\S)-\w*?p[ =]*(?P<secret>[0-9A-Fa-f]{8})\b"),
    # PWD  [43/0x2B]: 51243648 ( cannot be read )
    re.compile(r"\b(?:PWD|PACK) +\[[^]\n]*\]: (?P<secret>[0-9A-F]{4,8})\b"),
    # XYZ 3D printer...... 350EA09B | 6916   (hf mfu pwdgen)
    re.compile(r"\.{2,} (?P<secret>[0-9A-F]{8} \| [0-9A-F]{4})\b"),
    # Kd... AE A6 84 A6 DA B2 32 78  debit key   (iCLASS)
    re.compile(r"\bK[cd](?:\.+|:) (?P<secret>[0-9A-F]{2}(?: [0-9A-F]{2}){7})\b"),
    # MIFARE dkeyA...... 40 42 44 46 48 4A 7E 00   (hf mfu keygen)
    re.compile(
        r"(?i)\b(?:masterkey|dkey[ab]|aba|aes mk|mifare div)\.{2,} "
        r"(?P<secret>[0-9A-F]{2}(?: [0-9A-F]{2})+)"
    ),
    re.compile(r"(?i)\bpasskey\b\D{0,12}(?P<secret>\d{6})\b"),
    re.compile(r"\bble pairing\b.*?\s--k\w*[ =]+(?P<secret>\S+)"),
    # pm5 bwm wifi on --ssid Home --pwd "with spaces"
    re.compile(r"\bwifi on\b.*?\s--p(?:wd?)?[ =]+(?P<secret>\"[^\"]*\"?|'[^']*'?|\S+)"),
    re.compile(r"(?i)\bsignature\b[. :]*(?P<secret>[0-9A-F]{64,})"),
    # PWD_AUTH frame of an NTAG/Ultralight in a trace: 1B + 4 bytes
    re.compile(r"\| Rdr \|1B {1,2}(?P<secret>[0-9A-Fa-f]{2}(?: {1,2}[0-9A-Fa-f]{2}){3})"),
]
# Brute force completed. Key found:     FFFFFFFFFFFF |   (anywhere in a line that talks about keys)
KEY_LINE = re.compile(r"(?i)\bkeys?[ab]?\b")
CLASSIC_KEY = re.compile(r"\b(?P<secret>[0-9A-Fa-f]{12})\b")
# [=]    0 |   3 | FF FF FF FF FF FF FF 07 80 69 FF FF FF FF FF FF | ................
BLOCK_ROW = re.compile(
    r"(?P<start>^\[=\][\s\d|]*?\b(?P<block>\d+) \| )(?P<data>(?:[0-9A-Fa-f]{2} ){16})\|.*"
)
# NTAG and Ultralight dumps: the header says which page is the last, and so which ones hold secrets
VERSION = re.compile(r"^\[=\] Version\.+ (?P<version>[0-9A-F]{2}(?: [0-9A-F]{2}){7})")
LAST_PAGE = re.compile(r"Max data page\.+ (?P<page>\d+)\b")
# [=]  43/0x2B | 51 24 36 48 | ? | Q$6H
PAGE_ROW = re.compile(
    r"^(?P<start>\[=\]\s+(?P<page>\d+)/0x[0-9A-Fa-f]{2} \| )"
    r"(?:[0-9A-Fa-f]{2} ){4}\|(?P<lock>[^|]*)\|.*$"
)
# T55xx dumps: [+]  07 | 51243648 | Q$6H. Block 0 says whether block 7 is the password
T55XX_HEADER = re.compile(r"^\[\+\] blk \| hex data \|")
T55XX_ROW = re.compile(r"^(?P<start>\[\+\]  (?P<block>\d\d) \| )(?P<data>[0-9A-F]{8}) \|.*$")
T55XX_ASKS_FOR_PASSWORD = 0x10
# A MIFARE Classic trailer given to a command: -d A0A1A2A3A4A5FF078069B0B1B2B3B4B5
BLOCK_ARGUMENT = re.compile(r"(?P<start>(?<!\S)(?:-\w*?d|--data)[ =]*)(?P<data>[0-9A-Fa-f]{32})\b")
# Any data given to a command: a value in hexadecimal of 4 bytes or more, together or in pairs
DATA_ARGUMENT = re.compile(
    r"(?P<start>(?:^|\s)(?:-\w*?|--[\w-]+=)?)"
    r"(?:[0-9A-Fa-f]{8,}|[0-9A-Fa-f]{2}(?: +[0-9A-Fa-f]{2}){3,})(?=\s|$)"
)
# | Rdr |A2  2B  51  24  36  48  AB  CD |   (writing a page, in a trace)
PAGE_WRITE = re.compile(
    r"(?P<start>\| Rdr \|A2 +(?P<page>[0-9A-F]{2}) +)[0-9A-F]{2}(?: +[0-9A-F]{2}){3}"
)
# The tag answers PWD_AUTH with the PACK, which is 2 bytes, and the CRC
PACK_ANSWER = re.compile(r"(?<=\| Tag \|)(?P<secret>[0-9A-Fa-f]{2} {1,2}[0-9A-Fa-f]{2})(?= )")


def redact(text: str, secret_pages: Collection[int] = ()) -> tuple[str, int]:
    """The masked text, and how many secrets were masked.

    `secret_pages`: in a trace, the pages of the tag that hold its password, PACK or key.
    """
    reader = _Reader(secret_pages)
    lines = [reader.mask(line) for line in text.split("\n")]
    return "\n".join(lines), reader.total


def redact_command(command: str, *, hide_data: bool) -> str:
    """For the log. `hide_data` if it writes where keys may be: then the data may be one."""
    if hide_data:
        command = DATA_ARGUMENT.sub(rf"\g<start>{MASK}", command)
    return redact(command)[0]


class _Reader:
    """Goes through the lines in order, as some only make sense after the previous ones."""

    def __init__(self, written_secrets: Collection[int]) -> None:
        self.total = 0
        self._written_secrets = written_secrets
        self._secret_pages: set[int] = set()
        self._version = b""
        self._pack_comes_next = False
        self._in_t55xx = self._t55xx_has_password = False

    def mask(self, line: str) -> str:
        if shown := VERSION.search(line):
            self._version = bytes.fromhex(shown["version"])
        if last := LAST_PAGE.search(line):
            self._secret_pages = _secret_pages(int(last["page"]) + 1, self._version)
        line = self._mask_rows(line)
        for pattern in self._patterns(line):
            line, count = pattern.subn(_mask, line)
            self.total += count
        return line

    def _patterns(self, line: str) -> list[re.Pattern[str]]:
        patterns = PATTERNS
        if self._pack_comes_next and "| Tag |" in line:
            patterns = [PACK_ANSWER, *PATTERNS]
            self._pack_comes_next = False
        elif "| Rdr |" in line:
            self._pack_comes_next = "| Rdr |1B " in line
        return [*patterns, CLASSIC_KEY] if KEY_LINE.search(line) else patterns

    def _mask_rows(self, line: str) -> str:
        """The rows of a table, where what is secret depends on the block or page."""
        for pattern in (BLOCK_ROW, BLOCK_ARGUMENT):
            masked = pattern.sub(_mask_trailer, line)
            self.total += 2 * (masked != line)
            line = masked
        if (row := PAGE_ROW.match(line)) and int(row["page"]) in self._secret_pages:
            self.total += 1
            return f"{row['start']}{MASK} |{row['lock']}| {MASK}"
        if (sent := PAGE_WRITE.search(line)) and int(sent["page"], 16) in self._written_secrets:
            self.total += 1
            return PAGE_WRITE.sub(rf"\g<start>{MASK}", line)
        return self._mask_t55xx(line)

    def _mask_t55xx(self, line: str) -> str:
        if T55XX_HEADER.match(line):
            self._in_t55xx, self._t55xx_has_password = True, False
        row = T55XX_ROW.match(line) if self._in_t55xx else None
        if row and row["block"] == "00":
            self._t55xx_has_password = bool(int(row["data"], 16) & T55XX_ASKS_FOR_PASSWORD)
        if not row or row["block"] != "07" or not self._t55xx_has_password:
            return line
        self.total += 1
        return f"{row['start']}{MASK} | {MASK}"


def _secret_pages(count: int, version: bytes) -> set[int]:
    """The pages with the password and the PACK, or the key, of a dump with that many pages."""
    if overwritten := overwritten_pages(count, version):
        return overwritten
    return {page for layout in LAYOUTS if layout.pages == count for page in layout.secrets}


def _mask_trailer(match: re.Match[str]) -> str:
    """The last block of each MIFARE Classic sector holds both keys, and its text shows them too."""
    groups = match.groupdict()
    data = bytes.fromhex(match["data"])
    # The data given to a command does not say its block, but the access bits give it away
    block = int(groups.get("block") or 3)
    if not is_trailer(block) or not Access.of(list(data)):
        return match[0]
    separator = " " if " " in match["data"] else ""
    access = (
        data[KEY : BLOCK - KEY].hex(" ").upper() if separator else data[KEY : BLOCK - KEY].hex()
    )
    end = " |" if separator else ""
    return f"{match['start']}{MASK}{separator}{access}{separator}{MASK}{end}"


def _mask(match: re.Match[str]) -> str:
    start, end = (position - match.start() for position in match.span("secret"))
    return match.group(0)[:start] + MASK + match.group(0)[end:]
