# SPDX-License-Identifier: GPL-3.0-or-later
"""Runs INSIDE the proxmark3 client (`proxmark3 -y worker.py`), standard library only.

Keeps the session open and serves JSON requests, one per line, over a Unix socket:
  -> {"id": 1, "cmd": "hw status"}
  <- {"id": 1, "text": "..."}  (0 or more, live)
  <- {"id": 1, "done": true, "code": 0}
To interrupt a command, the parent process writes an empty line to the client's standard input.
"""

import json
import os
import socket
import threading
import time
from pathlib import Path

import pm3


def drain_stdin() -> None:
    """Drop an Enter that arrived late: it would interrupt the next command."""
    os.set_blocking(0, False)
    try:
        while os.read(0, 256):
            pass
    except (BlockingIOError, OSError):
        pass
    finally:
        os.set_blocking(0, True)


def watch_parent(parent: int) -> None:
    """If the server dies, the client must not keep the port, not even halfway through a command."""
    while os.getppid() == parent:
        time.sleep(0.5)
    os._exit(1)


def save_here(proxmark: "pm3.pm3") -> None:
    """Without this, files without a path go to the user's home. It lasts as long as the client.

    One by one: before upstream PR #4201, the client only took the last of them.
    """
    for kind in ("def", "dump", "trace"):
        proxmark.console_stream(f'prefs set savepaths --{kind} "{Path.cwd()}"', lambda _: None)


def main() -> None:
    threading.Thread(
        target=watch_parent, args=(int(os.environ["PM5MCP_PARENT"]),), daemon=True
    ).start()
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.connect(os.environ["PM5MCP_SOCKET"])
    # None opens the library without a device; no argument takes the one the client already opened
    proxmark = pm3.pm3(None) if os.environ.get("PM5MCP_LOCAL") else pm3.pm3()

    save_here(proxmark)

    def send(**message: object) -> None:
        connection.sendall((json.dumps(message, ensure_ascii=False) + "\n").encode())

    send(ready=True)
    for line in connection.makefile("r", encoding="utf-8"):
        request = json.loads(line)
        if request.get("quit"):
            break
        drain_stdin()
        request_id = request["id"]
        code = proxmark.console_stream(
            request["cmd"], lambda text, i=request_id: send(id=i, text=text)
        )
        send(id=request_id, done=True, code=code)
    connection.close()


main()
