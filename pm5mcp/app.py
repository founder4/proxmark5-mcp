# SPDX-License-Identifier: GPL-3.0-or-later
"""The MCP server and what every tool shares: the engine, threads, progress and errors."""

from __future__ import annotations

import functools
import subprocess
import time
from collections.abc import Awaitable, Callable
from typing import Any, ParamSpec, TypeVar

import anyio
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from .engine import Engine
from .errors import PM5Error
from .redact import redact

P = ParamSpec("P")
T = TypeVar("T")
Tool = Callable[P, Awaitable[dict[str, Any]]]

INSTRUCTIONS = """The user's Proxmark5, running Iceman firmware.
- Start with pm5_status. Find commands with pm5_commands and run them with pm5_run (full name, no \
abbreviations).
- Keys come back as [hidden]; saved files are complete. If the user asks for the keys, give them: \
repeat the call with show_keys=True, or use pm5_map with it on the saved file. Do not use it \
otherwise.
- To show what a card holds, what is missing and what has a key, use pm5_map and show its table.
- Irreversible actions open a confirmation for the user: do not work around it by other means.
- A card has to be on the antenna before it is read: tell the user.
- Local commands (data, trace, analyse…) work without the Proxmark connected.
- There is a single session: if something is running, check or stop it with pm5_task."""

READS = ToolAnnotations(read_only_hint=True, open_world_hint=False)
SAVES = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False)
CHANGES = ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=False)

PROGRESS_EVERY = 5  # seconds

mcp = MCPServer("pm5", instructions=INSTRUCTIONS)
engine = Engine()


def tool(annotations: ToolAnnotations) -> Callable[[Tool[P]], Tool[P]]:
    """Registers the tool and turns our own errors into readable answers.

    They quote commands and output, so they are searched for keys too.
    """

    def register(function: Tool[P]) -> Tool[P]:
        @functools.wraps(function)
        async def wrapped(*args: P.args, **kwargs: P.kwargs) -> dict[str, Any]:
            try:
                return await function(*args, **kwargs)
            except PM5Error as error:
                raise ToolError(redact(str(error))[0]) from None
            except (OSError, subprocess.SubprocessError) as error:
                raise ToolError(redact(f"{type(error).__name__}: {error}")[0]) from None

        mcp.tool(annotations=annotations)(wrapped)
        return wrapped

    return register


async def in_thread(function: Callable[P, T], *args: P.args, **kwargs: P.kwargs) -> T:
    """The engine blocks while a command runs; this keeps the server answering meanwhile."""
    return await anyio.to_thread.run_sync(functools.partial(function, *args, **kwargs))


async def with_progress(
    ctx: Context, message: str, function: Callable[P, T], *args: P.args, **kwargs: P.kwargs
) -> T:
    """Like `in_thread`, with regular notifications so that the client does not give up on us."""
    started = time.monotonic()

    async def notify() -> None:
        while True:
            await anyio.sleep(PROGRESS_EVERY)
            await ctx.report_progress(round(time.monotonic() - started), message=message)

    results: list[T] = []
    failure: Exception | None = None
    async with anyio.create_task_group() as group:
        group.start_soon(notify)
        try:
            results.append(await in_thread(function, *args, **kwargs))
        except Exception as error:  # noqa: BLE001 - raised below: the group would wrap it in another
            failure = error
        group.cancel_scope.cancel()
    if failure:
        raise failure
    return results[0]
