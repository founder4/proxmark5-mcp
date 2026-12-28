# SPDX-License-Identifier: GPL-3.0-or-later
"""Runs INSIDE the client before a script. What a Python script prints then arrives as it goes.

The client ignores PYTHONUNBUFFERED, but keeps Python open from one script to the next.
"""

import sys

sys.stdout.reconfigure(line_buffering=True)  # type: ignore[union-attr]
