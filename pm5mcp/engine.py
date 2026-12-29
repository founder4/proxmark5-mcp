# SPDX-License-Identifier: GPL-3.0-or-later
"""Sole owner of the Proxmark: one session, one command at a time.

The session stays open between commands. After a few seconds without use it is closed and the port
released, so that other programs can have it.
"""

from __future__ import annotations

import atexit
import contextlib
import re
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any

from . import config, scripts
from .errors import BusyError, NoDeviceError, OtherProtocolError, PM5Error
from .ports import PortLock, choose_port, is_at_hand, programs_using
from .session import BUTTON, Result, Session

PORT_WAIT = 12  # seconds to wait for another program to release the port
ATTEMPTS = 3
# The Proxmark prints their answer and the client does not wait for it. Over the air it arrives
# during the next command, or gets lost
ANSWER_LATE = re.compile(
    r"mem\s+spiffs\s+(info|tree|check|test|mount|unmount)\b(?!.*\s(-h|--help)\b)"
)
SEE_TASK = "check or stop it with pm5_task"


class Task:
    """A command running in the background."""

    def __init__(self, command: str, kind: str, details: dict[str, Any]) -> None:
        self.command = command
        self.kind = kind  # command, sniff or emulation
        self.details = details
        self.chunks: list[str] = []
        self.result: Result | None = None
        self.error = ""

    @property
    def done(self) -> bool:
        return self.result is not None or bool(self.error)


class Engine:
    def __init__(self) -> None:
        self.task: Task | None = None
        self._in_use = threading.Lock()
        self._current = ""
        self._can_be_stopped = True
        self._turns = 0
        self._interrupt = threading.Event()
        self._session: Session | None = None
        self._port_lock: PortLock | None = None
        self._idle_timer: threading.Timer | None = None
        atexit.register(self.close)

    def run(self, command: str, limit_s: float = 60, *, local: bool = False) -> Result:
        """`local` commands do not use the Proxmark, so they work even if none is connected."""
        with self.turn(command):
            return self._run(command, limit_s, local=local)

    def launch(
        self,
        command: str,
        limit_s: float,
        *,
        kind: str = "command",
        then: str = "",
        local: bool = False,
        details: dict[str, Any] | None = None,
    ) -> Task:
        """Runs a command in the background.

        `then` is another command to run when it ends, without letting go of the Proxmark.
        """
        if self.task and not self.task.done:
            raise BusyError(f"There is already a task running: `{self.task.command}`", SEE_TASK)
        task = Task(command, kind, details or {})
        started = threading.Event()
        threading.Thread(
            target=self._work,
            args=(task, limit_s, then, started),
            kwargs={"local": local},
            daemon=True,
        ).start()
        started.wait(60)
        if task.error:
            raise PM5Error(task.error)
        self.task = task
        return task

    def _work(
        self, task: Task, limit_s: float, then: str, started: threading.Event, *, local: bool
    ) -> None:
        """Runs the task in its own thread."""
        try:
            with self.turn(task.command):
                # Opened before calling it started, so that a failure is returned at once
                self._open(local=local)
                started.set()
                result = self._run(task.command, limit_s, task.chunks.append, local=local)
                if then:
                    self._interrupt.clear()
                    result.text += "\n" + self._run(then, 60).text
                task.result = result
        except Exception as error:  # noqa: BLE001 - whoever looks at the task will see it
            task.error = str(error)
        finally:
            started.set()

    def finish(self, task: Task, *, needs_button: bool = False) -> None:
        """Stops the task and waits for it to end.

        With `needs_button` the firmware only looks at the physical button. Killing the client
        would not help: the Proxmark would stay in that loop, ignoring USB, until it is pressed.
        """
        if not task.done and not needs_button:
            self._interrupt.set()
        deadline = time.monotonic() + (25 if needs_button else 15)
        while not task.done:
            if time.monotonic() > deadline:
                raise PM5Error(
                    f"`{task.command}` is still running", f"{BUTTON} and repeat the call"
                )
            time.sleep(0.05)

    @property
    def foreground(self) -> str:
        """What is running for a call that has not returned yet, if anything."""
        return "" if self.task and not self.task.done else self._current

    def stop_foreground(self) -> None:
        """Interrupts it, and waits for it to let go. Its own call returns what it had printed."""
        what, turn = self._current, self._turns
        if not what:
            return  # it has just ended
        if not self._can_be_stopped:
            raise BusyError(f"`{what}` must not be cut halfway", "wait until it finishes")
        self._interrupt.set()
        deadline = time.monotonic() + 15
        while self._current and self._turns == turn:
            if time.monotonic() > deadline:
                raise PM5Error(f"`{what}` is still running", f"{BUTTON} and repeat the call")
            time.sleep(0.05)

    @contextlib.contextmanager
    def turn(self, what: str, wait: float = 3, *, can_be_stopped: bool = True) -> Iterator[None]:
        """Reserves the Proxmark. Everything that uses it goes through here."""
        if not self._in_use.acquire(timeout=wait):
            raise BusyError(f"The Proxmark is busy with `{self._current}`", SEE_TASK)
        self._interrupt.clear()
        self._turns += 1
        self._can_be_stopped = can_be_stopped
        self._current = what
        try:
            yield
        finally:
            self._current = ""
            self._in_use.release()

    @contextlib.contextmanager
    def exclusive(self, what: str) -> Iterator[str]:
        """Reserves the port for another mode of the client, such as dumping or flashing."""
        with self.turn(what, can_be_stopped=False):
            self._cancel_idle_timer()
            self.release()
            port = choose_port()
            lock = PortLock(port)
            lock.acquire()
            try:
                yield port
            finally:
                lock.release()

    def release(self) -> None:
        """Closes the session and lets go of the port. Only for whoever holds the turn."""
        if self._session:
            self._session.close()
            self._session = None
        if self._port_lock:
            self._port_lock.release()
            self._port_lock = None

    def close(self) -> None:
        self._cancel_idle_timer()
        self._interrupt.set()
        if self._in_use.acquire(timeout=5):
            try:
                self.release()
            finally:
                self._in_use.release()
        elif self._session:
            self._session.kill()

    @property
    def connection(self) -> str | None:
        """The port in use, if any."""
        return self._session.port if self._session else None

    def _run(
        self,
        command: str,
        limit_s: float,
        on_text: Callable[[str], None] | None = None,
        *,
        local: bool = False,
    ) -> Result:
        if scripts.is_script(command):
            return self._run_script(command, limit_s, on_text, local=local)
        try:
            session = self._open(local=local)
            result = session.run(command, limit_s, self._interrupt, on_text)
            if ANSWER_LATE.match(command.strip()):
                self._add_late_answer(session, result, limit_s, on_text)
            if command.startswith("hw reset"):
                self.release()
            return result
        finally:
            if self._session and not self._session.alive:
                self.release()
            if self._session:
                self._start_idle_timer()

    def _add_late_answer(
        self,
        session: Session,
        result: Result,
        limit_s: float,
        on_text: Callable[[str], None] | None,
    ) -> None:
        """The Proxmark does one thing at a time: once it answers a ping, it has printed it all."""
        deadline = time.monotonic() + limit_s
        while not self._interrupt.is_set():
            ping = session.run("hw ping", 10, self._interrupt)
            late = "".join(f"\n{x}" for x in ping.text.split("\n") if x.startswith("[#]"))
            result.text += late
            if late and on_text:
                on_text(late)
            if not ping.code or time.monotonic() > deadline:
                return

    def _run_script(
        self, command: str, limit_s: float, on_text: Callable[[str], None] | None, *, local: bool
    ) -> Result:
        """In a client of its own. The session gives it the port, once it knows that it works."""
        session = self._open(local=local)
        session.close()
        self._session = None
        try:
            return scripts.run(session.port, command, limit_s, self._interrupt, on_text)
        finally:
            self.release()

    def _open(self, *, local: bool = False) -> Session:
        self._cancel_idle_timer()
        if self._session and self._session.alive and (self._session.port or local):
            return self._session
        self.release()
        if local and not is_at_hand():
            self._session = Session(None)
        else:
            self._session = self._connect()
        return self._session

    def _connect(self) -> Session:
        failures = 0
        deadline = time.monotonic() + PORT_WAIT
        while True:
            started, port = time.monotonic(), None
            try:
                port = choose_port()
                return self._open_port(port)
            except OtherProtocolError:
                raise  # it does answer: trying again would not change anything
            except NoDeviceError:
                others = programs_using(port) if port else {}
                if not others and time.monotonic() - started > 5:
                    raise  # it took too long to be a passing failure: it does not answer
                if others:
                    if time.monotonic() > deadline:
                        who = ", ".join(f"{name} (PID {pid})" for pid, name in others.items())
                        raise BusyError(f"The Proxmark port is held by {who}", "close it") from None
                    time.sleep(0.2)
                    continue
                failures += 1
                if failures == ATTEMPTS:
                    raise
                time.sleep(1)

    def _open_port(self, port: str) -> Session:
        lock = PortLock(port)
        lock.acquire()
        try:
            session = Session(port)
        except BaseException:
            lock.release()
            raise
        self._port_lock = lock
        return session

    def _start_idle_timer(self) -> None:
        self._cancel_idle_timer()
        self._idle_timer = threading.Timer(config.IDLE, self._release_if_idle)
        self._idle_timer.daemon = True
        self._idle_timer.start()

    def _cancel_idle_timer(self) -> None:
        if self._idle_timer:
            self._idle_timer.cancel()

    def _release_if_idle(self) -> None:
        if self._in_use.acquire(blocking=False):
            try:
                self.release()
            finally:
                self._in_use.release()
