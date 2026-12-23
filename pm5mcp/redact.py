# SPDX-License-Identifier: GPL-3.0-or-later
"""Masks keys and passwords in the client's output before it goes back to the agent.

It works by patterns: it covers the client's known formats, not every possible one. Files saved to
disk are always complete.
"""

from __future__ import annotations

import re

from .cardmap import BLOCK, KEY, LAYOUTS, Access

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
    # The key given to a command: hf mf fchk -k FFFFFFFFFFFF
    re.compile(r"(?<!\S)-k[ =]+(?P<secret>[0-9A-Fa-f]{6,})\b"),
    re.compile(r"(?i)\bpasskey\b\D{0,12}(?P<secret>\d{6})\b"),
    re.compile(r"(?i)\bsignature\b[. :]*(?P<secret>[0-9A-F]{64,})"),
    # PWD_AUTH frame of an NTAG/Ultralight in a trace: 1B + 4 bytes
    re.compile(r"\| Rdr \|1B {1,2}(?P<secret>[0-9A-Fa-f]{2}(?: {1,2}[0-9A-Fa-f]{2}){3})"),
]
# Brute force completed. Key found:     FFFFFFFFFFFF |   (anywhere in a line that talks about keys)
KEY_LINE = re.compile(r"(?i)\bkeys?\b")
CLASSIC_KEY = re.compile(r"\b(?P<secret>[0-9A-Fa-f]{12})\b")
# [=]    0 |   3 | FF FF FF FF FF FF FF 07 80 69 FF FF FF FF FF FF | ................
BLOCK_ROW = re.compile(
    r"(?P<start>^\[=\][\s\d|]*?\b(?P<block>\d+) \| )(?P<data>(?:[0-9A-Fa-f]{2} ){16})\|.*"
)
# NTAG and Ultralight dumps: the header says which page is the last, and so which ones hold secrets
LAST_PAGE = re.compile(r"Max data page\.+ (?P<page>\d+)\b")
# [=]  43/0x2B | 51 24 36 48 | ? | Q$6H
PAGE_ROW = re.compile(
    r"^(?P<start>\[=\]\s+(?P<page>\d+)/0x[0-9A-Fa-f]{2} \| )"
    r"(?:[0-9A-Fa-f]{2} ){4}\|(?P<lock>[^|]*)\|.*$"
)
ULTRALIGHT_C_KEY = range(44, 48)  # its 3DES key; a card of 48 pages
# The tag answers PWD_AUTH with the PACK, which is 2 bytes, and the CRC
PACK_ANSWER = re.compile(r"(?<=\| Tag \|)(?P<secret>[0-9A-Fa-f]{2} {1,2}[0-9A-Fa-f]{2})(?= )")


def redact(text: str) -> tuple[str, int]:
    """The masked text, and how many secrets were masked."""
    total = 0
    lines = []
    pack_comes_next = False
    secret_pages: set[int] = set()
    for line in text.split("\n"):
        if last := LAST_PAGE.search(line):
            secret_pages = _secret_pages(int(last["page"]))
        patterns = PATTERNS
        if pack_comes_next and "| Tag |" in line:
            patterns = [PACK_ANSWER, *PATTERNS]
            pack_comes_next = False
        elif "| Rdr |" in line:
            pack_comes_next = "| Rdr |1B " in line
        if KEY_LINE.search(line):
            patterns = [*patterns, CLASSIC_KEY]
        masked = BLOCK_ROW.sub(_mask_trailer, line)
        total += 2 * (masked != line)
        if (row := PAGE_ROW.match(masked)) and int(row["page"]) in secret_pages:
            masked = f"{row['start']}{MASK} |{row['lock']}| {MASK}"
            total += 1
        for pattern in patterns:
            masked, count = pattern.subn(_mask, masked)
            total += count
        lines.append(masked)
    return "\n".join(lines), total


def _secret_pages(last: int) -> set[int]:
    """The pages with the password and the PACK, or the key, of a dump whose last page is that."""
    pages = last + 1
    if pages == ULTRALIGHT_C_KEY.stop:
        return set(ULTRALIGHT_C_KEY)
    for layout in LAYOUTS:
        if layout.config and layout.pages == pages:
            return {layout.config + 2, layout.config + 3}
    return set()


def _mask_trailer(match: re.Match[str]) -> str:
    """The last block of each MIFARE Classic sector holds both keys, and its text shows them too."""
    block, data = int(match["block"]), match["data"].split()
    is_last = block % 4 == 3 if block < 128 else block % 16 == 15
    if not is_last or not Access.of([int(byte, 16) for byte in data]):
        return match[0]
    return f"{match['start']}{MASK} {' '.join(data[KEY : BLOCK - KEY])} {MASK} |"


def _mask(match: re.Match[str]) -> str:
    start, end = (position - match.start() for position in match.span("secret"))
    return match.group(0)[:start] + MASK + match.group(0)[end:]
