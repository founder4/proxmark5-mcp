# SPDX-License-Identifier: GPL-3.0-or-later
"""Errors returned to the agent as they are, with a hint about what to do next."""

from __future__ import annotations


class PM5Error(Exception):
    """Base of the errors we raise on purpose. `hint` tells the agent how to get past it."""

    def __init__(self, message: str, hint: str = "") -> None:
        super().__init__(message + (f". Hint: {hint}" if hint else ""))
        self.hint = hint


class NoDeviceError(PM5Error):
    """There is no Proxmark, or it does not answer."""


class OtherProtocolError(NoDeviceError):
    """It answers, but its firmware is of a version that this client does not understand."""


class BusyError(PM5Error):
    """Something else is using the Proxmark."""


class InvalidCommandError(PM5Error):
    """The client has no such command, or it is not written in full."""


class NotAllowedError(PM5Error):
    """The server refuses to do it, whoever asks."""
