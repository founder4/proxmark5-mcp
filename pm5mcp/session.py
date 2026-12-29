# SPDX-License-Identifier: GPL-3.0-or-later
"""An open Proxmark client that takes commands one by one."""

from __future__ import annotations

import contextlib
import json
import os
import queue
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import config
from .errors import NoDeviceError, OtherProtocolError, PM5Error
from .ports import is_wireless

BUTTON = (
    "ask the user for one short press of the Proxmark button (holding it starts the standalone "
    "mode, and a double press switches it off)"
)
OUT_OF_REACH = (
    "check that it is switched on and within reach, and that nothing else is connected to it: over "
    "the air it only takes one client"
)
USB_START = 10  # seconds
# Finding the name takes up to 5 s. Over Bluetooth, the client looks for it three times
WIRELESS_START = {"tcp:": 20, "udp:": 20, "ble:": 45}
INTERRUPT_GRACE = 10  # what a command gets to stop by itself after being interrupted
# What the client says when the firmware speaks another protocol, with both versions
# It says so and goes on, but every command after that fails: it does not connect again
LINK_LOST = "Communicating with Proxmark3 device failed"
OTHER_PROTOCOL = re.compile(r"Capabilities structure version .*\((v\d+) != (v\d+)\)")
LONGEST_SOCKET_FOLDER = 70  # the path of a Unix socket is limited to about 100 characters


@dataclass
class Result:
    command: str
    text: str
    code: int | None
    seconds: float
    interrupted: bool = False


def clean(text: str) -> str:
    """Removes colours and keeps only the last state of each progress bar."""
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)
    return "\n".join(line.rstrip("\r").rsplit("\r", 1)[-1].rstrip() for line in text.split("\n"))


def run_offline(*commands: str, limit_s: float = 60) -> str:
    """Runs commands that do not need the Proxmark in a client of their own, and closes it."""
    result = subprocess.run(
        [config.client(), "--incognito", "-c", "; ".join(commands)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        timeout=limit_s,
        check=False,
    )
    text = clean(result.stdout)
    _, end_of_banner, output = text.partition("No history will be recorded")
    return (output if end_of_banner else text).strip("\n")


class Session:
    """The client, with `worker.py` running inside and passing our commands on.

    Without a port it only takes commands that do not use the Proxmark.
    """

    def __init__(self, port: str | None) -> None:
        self.port = port
        self._messages: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._last_id = 0
        self._link_lost = False
        default_is_long = len(tempfile.gettempdir()) > LONGEST_SOCKET_FOLDER
        self._folder = tempfile.TemporaryDirectory(
            prefix="pm5mcp-", dir="/tmp" if default_is_long else None
        )
        self._output = Path(self._folder.name, "client.txt")
        socket_path = str(Path(self._folder.name, "s"))
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(socket_path)
            listener.listen(1)
            self.process = self._start_client(socket_path)
            self._connection = self._wait_for_worker(listener)
        threading.Thread(target=self._receive, daemon=True).start()
        self._check_it_is_ready()

    def _start_client(self, socket_path: str) -> subprocess.Popen[bytes]:
        config.CAPTURES.mkdir(parents=True, exist_ok=True)
        env = {**os.environ, "PM5MCP_SOCKET": socket_path, "PM5MCP_PARENT": str(os.getpid())}
        port_args = ["-p", self.port] if self.port else []
        if not self.port:
            env["PM5MCP_LOCAL"] = "1"
        with self._output.open("w") as output:
            return subprocess.Popen(
                [config.client(), "--incognito", *port_args, "-y", str(config.WORKER)],
                stdin=subprocess.PIPE,
                stdout=output,
                stderr=subprocess.STDOUT,
                cwd=config.CAPTURES,  # where files without a path end up
                umask=0o077,
                start_new_session=True,
                env=env,
            )

    def _wait_for_worker(self, listener: socket.socket) -> socket.socket:
        deadline = time.monotonic() + WIRELESS_START.get((self.port or "")[:4], USB_START)
        listener.settimeout(0.2)
        while True:
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                if self.process.poll() is None and time.monotonic() < deadline:
                    continue
                self.kill()
                raise self._why_it_did_not_start() from None
            # On some platforms it inherits the timeout of the listener
            connection.settimeout(None)
            return connection

    def _why_it_did_not_start(self) -> PM5Error:
        last_lines = self._last_lines()
        if "invalid parameter" in last_lines:
            return PM5Error(
                "This client was built without Python support, which is required",
                "rebuild it with the Python headers installed",
            )
        if self._was_denied_bluetooth():
            return PM5Error(
                "macOS closed the client: the program that started this server has no permission "
                "to use Bluetooth",
                "use Wi-Fi (tcp:Proxmark5.local) or the cable, or start the server from a program "
                "that can have it, such as a terminal",
            )
        stuck = f"if it was left sniffing or emulating, {BUTTON}"
        return self._other_protocol() or NoDeviceError(
            f"The client could not open the Proxmark: {last_lines}",
            f"{OUT_OF_REACH}. And {stuck}" if is_wireless(self.port) else stuck,
        )

    def _was_denied_bluetooth(self) -> bool:
        """macOS aborts whoever uses Bluetooth without saying what for, and shows no question."""
        return (
            sys.platform == "darwin"
            and (self.port or "").startswith("ble:")
            and self.process.returncode == -signal.SIGABRT
        )

    def _check_it_is_ready(self) -> None:
        try:
            ready = self._messages.get(timeout=USB_START)
        except queue.Empty:
            ready = None
        # When the port fails the client starts anyway, in offline mode
        went_offline = self.port and "OFFLINE" in self._output.read_text(errors="replace")
        if not ready or went_offline:
            error = self._other_protocol() or NoDeviceError(
                f"The Proxmark does not answer: {self._last_lines()}",
                OUT_OF_REACH if is_wireless(self.port) else "",
            )
            self.close()
            raise error

    def _other_protocol(self) -> OtherProtocolError | None:
        found = OTHER_PROTOCOL.search(clean(self._output.read_text(errors="replace")))
        if not found:
            return None
        return OtherProtocolError(
            f"The firmware of the Proxmark speaks protocol {found[1]} and the client {found[2]}",
            "they have to be of the same version: pm5_flash(parts=['os']) writes the one that was "
            "built with the client",
        )

    def _last_lines(self) -> str:
        lines = clean(self._output.read_text(errors="replace")).split("\n")
        return " / ".join([x.strip() for x in lines if x.strip() and "Hint:" not in x][-3:])

    def _receive(self) -> None:
        """Runs in its own thread. A None in the queue means that the connection is over."""
        with (
            contextlib.suppress(OSError, ValueError),
            self._connection.makefile("r", encoding="utf-8") as lines,
        ):
            for line in lines:
                self._messages.put(json.loads(line))
        self._messages.put(None)

    def _send(self, message: dict[str, Any]) -> None:
        # If the client is gone, _receive() is the one to notice
        with contextlib.suppress(OSError):
            self._connection.sendall((json.dumps(message) + "\n").encode())

    @property
    def alive(self) -> bool:
        """Whether it can take commands. The client may outlive its link with the Proxmark."""
        return self.process.poll() is None and not self._lost_the_link()

    def _lost_the_link(self) -> bool:
        # Between commands, nobody takes what the client says and it ends up in its output
        return self._link_lost or LINK_LOST in clean(self._output.read_text(errors="replace"))

    def run(
        self,
        command: str,
        limit_s: float,
        interrupt: threading.Event,
        on_text: Callable[[str], None] | None = None,
    ) -> Result:
        """Runs a command to the end, or until the time limit or `interrupt`."""
        self._last_id += 1
        self._send({"id": self._last_id, "cmd": command})
        started = time.monotonic()
        interrupted_at: float | None = None
        chunks: list[str] = []
        while True:
            now = time.monotonic()
            if interrupted_at is None and (now - started > limit_s or interrupt.is_set()):
                interrupted_at = now
                self._press_enter()
            if interrupted_at is not None and now - interrupted_at > INTERRUPT_GRACE:
                self.kill()
                raise PM5Error(
                    f"`{command}` did not respond and the session was closed. {_tail(chunks)}",
                    f"{BUTTON}, as it may still be busy",
                )
            message = self._next_message()
            if message is None:
                self.kill()
                raise self._connection_lost(command, chunks)
            if message.get("id") != self._last_id:
                continue  # nothing new, or leftovers of the previous command
            if "text" in message:
                chunks.append(message["text"])
                if on_text:
                    on_text(message["text"])
            if message.get("done"):
                text = clean("".join(chunks)).strip("\n")
                if LINK_LOST in text:
                    self._link_lost = True
                    raise self._connection_lost(command, chunks)
                return Result(
                    command=command,
                    text=text,
                    code=message["code"],
                    seconds=round(time.monotonic() - started, 2),
                    interrupted=interrupted_at is not None,
                )

    def _connection_lost(self, command: str, chunks: list[str]) -> NoDeviceError:
        return NoDeviceError(
            f"The connection was lost during `{command}`. {_tail(chunks)}",
            "did it go out of reach, or was it switched off? The next command connects again"
            if is_wireless(self.port)
            else "was it unplugged or switched off?",
        )

    def _next_message(self) -> dict[str, Any] | None:
        """An empty one if nothing arrives in a moment, and None if the connection is over."""
        try:
            return self._messages.get(timeout=0.1)
        except queue.Empty:
            return {}

    def _press_enter(self) -> None:
        """What a person would do in the client to stop a command."""
        if self.process.stdin:
            with contextlib.suppress(OSError, ValueError):
                self.process.stdin.write(b"\n")
                self.process.stdin.flush()

    def kill(self) -> None:
        with contextlib.suppress(ProcessLookupError):
            self.process.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.process.wait(5)

    def close(self) -> None:
        self._send({"quit": True})
        try:
            self.process.wait(4)
        except subprocess.TimeoutExpired:
            self.kill()
        with contextlib.suppress(OSError):
            self._connection.close()
        self._folder.cleanup()


def _tail(chunks: list[str]) -> str:
    return "Output: " + clean("".join(chunks))[-600:]
