# SPDX-License-Identifier: GPL-3.0-or-later
"""Runs the scripts of the client (`script run`), each in a client of its own.

They do not work in the session. `worker.py` is a Python script of the client too, and running
another inside it crashes the client. And .cmd scripts would only start when the worker ends.
"""

from __future__ import annotations

import codecs
import contextlib
import os
import select
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable

from . import config
from .errors import PM5Error
from .session import INTERRUPT_GRACE, Result, clean


def is_script(command: str) -> bool:
    return command.split()[:2] == ["script", "run"]


class _Output:
    """What the script prints, without what the client says before running it."""

    def __init__(self, command: str, on_text: Callable[[str], None] | None) -> None:
        self.before = ""
        self.started = False
        self.chunks: list[str] = []
        self._prompt = f"--> {command}\n"
        self._on_text = on_text
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")

    def add(self, data: bytes) -> None:
        text = self._decoder.decode(data)
        if not self.started:
            self.before, prompt, text = (self.before + text).partition(self._prompt)
            self.started = bool(prompt)
        if text:
            self.chunks.append(text)
            if self._on_text:
                self._on_text(text)


def run(
    port: str | None,
    command: str,
    limit_s: float,
    interrupt: threading.Event,
    on_text: Callable[[str], None] | None = None,
) -> Result:
    """Runs a script to the end, or until the time limit or `interrupt`."""
    command = command.strip()
    output = _Output(command, on_text)
    started = time.monotonic()
    interrupted_at: float | None = None
    process = _start(port, command)
    try:
        while (data := _read(process)) is not None:
            output.add(data)
            now = time.monotonic()
            if interrupted_at is None and (now - started > limit_s or interrupt.is_set()):
                interrupted_at = now
                _press_enter(process)
            if interrupted_at is not None and now - interrupted_at > INTERRUPT_GRACE:
                break
        code = None if data is not None else process.wait(5)
    finally:
        _kill(process)
    if not output.started:
        raise PM5Error(f"The client did not run the script: {clean(output.before)[-600:]}")
    return Result(
        command=command,
        text=clean("".join(output.chunks)).strip("\n"),
        code=code - 256 if code and code > 127 else code,  # those of the client are negative
        seconds=round(time.monotonic() - started, 2),
        interrupted=interrupted_at is not None,
    )


def _start(port: str | None, command: str) -> subprocess.Popen[bytes]:
    # As in worker.py: without this, files without a path go to the user's home
    paths = [f'prefs set savepaths --{x} "{config.CAPTURES}"' for x in ("def", "dump", "trace")]
    return subprocess.Popen(
        [
            *(sys.executable, str(config.GUARD), str(os.getpid())),
            *(config.client(), "--incognito", *(["-p", port] if port else [])),
            *("-c", ";".join([*paths, f"script run {config.LIVE}", command])),
        ],
        bufsize=0,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        cwd=config.CAPTURES,
        umask=0o077,
        start_new_session=True,
    )


def _read(process: subprocess.Popen[bytes]) -> bytes | None:
    """What has arrived, which may be nothing yet, or None if there will be no more."""
    if not process.stdout:
        return None
    if not select.select([process.stdout], [], [], 0.1)[0]:
        return b""
    return process.stdout.read(65536) or None


def _press_enter(process: subprocess.Popen[bytes]) -> None:
    """It stops the command that the script is running, but not always the script."""
    if process.stdin:
        with contextlib.suppress(OSError):
            process.stdin.write(b"\n")


def _kill(process: subprocess.Popen[bytes]) -> None:
    """Whatever is left: the client, and the programs that the script may have started."""
    if process.poll() is None:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait(5)
    for stream in (process.stdin, process.stdout):
        if stream:
            stream.close()
