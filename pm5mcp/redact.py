# SPDX-License-Identifier: GPL-3.0-or-later
"""Masks keys and passwords in the client's output before it goes back to the agent.

It works by patterns: it covers the client's known formats, not every possible one. Files saved to
disk are always complete.
"""

from __future__ import annotations

import re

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
    re.compile(r"(?i)\bpasskey\b\D{0,12}(?P<secret>\d{6})\b"),
    re.compile(r"(?i)\bsignature\b[. :]*(?P<secret>[0-9A-F]{64,})"),
    # PWD_AUTH frame of an NTAG/Ultralight in a trace: 1B + 4 bytes
    re.compile(r"\| Rdr \|1B {1,2}(?P<secret>[0-9A-Fa-f]{2}(?: {1,2}[0-9A-Fa-f]{2}){3})"),
]
# The tag answers PWD_AUTH with the PACK, which is 2 bytes, and the CRC
PACK_ANSWER = re.compile(r"(?<=\| Tag \|)(?P<secret>[0-9A-Fa-f]{2} {1,2}[0-9A-Fa-f]{2})(?= )")


def redact(text: str) -> tuple[str, int]:
    """The masked text, and how many secrets were masked."""
    total = 0
    lines = []
    pack_comes_next = False
    for line in text.split("\n"):
        patterns = PATTERNS
        if pack_comes_next and "| Tag |" in line:
            patterns = [PACK_ANSWER, *PATTERNS]
            pack_comes_next = False
        elif "| Rdr |" in line:
            pack_comes_next = "| Rdr |1B " in line
        masked = line
        for pattern in patterns:
            masked, count = pattern.subn(_mask, masked)
            total += count
        lines.append(masked)
    return "\n".join(lines), total


def _mask(match: re.Match[str]) -> str:
    start, end = (position - match.start() for position in match.span("secret"))
    return match.group(0)[:start] + MASK + match.group(0)[end:]
