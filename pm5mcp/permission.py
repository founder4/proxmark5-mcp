# SPDX-License-Identifier: GPL-3.0-or-later
"""Asking the user before doing something that cannot be undone.

The question is asked by the MCP client, not by the agent, so the agent cannot answer it.
"""

from __future__ import annotations

from mcp.server.mcpserver import AcceptedElicitation, Elicit, ElicitationResult
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, Field

from . import audit
from .redact import redact_command

TICK = "Yes, I want to do this"


class Confirmation(BaseModel):
    confirm: bool = Field(default=False, title=TICK)


Permission = ElicitationResult[Confirmation]
Question = Confirmation | Elicit[Confirmation]

# Counts as a no: if the tool later finds that it did need permission, it does nothing
NOT_ASKED = Confirmation(confirm=False)


def ask(action: str, consequences: str) -> Question:
    return Elicit(f"Proxmark5: {action}.\n\n{consequences}", Confirmation)


def require(permission: Permission, action: str) -> None:
    if isinstance(permission, AcceptedElicitation) and permission.data.confirm:
        return
    unticked = isinstance(permission, AcceptedElicitation)
    action = redact_command(action, hide_data=True)
    audit.record(action="rejected", what=action, unticked=unticked)
    why = ""
    if unticked:
        why = (
            f'. They accepted without ticking "{TICK}", which counts as a no:'
            " if they meant yes, they have to tick it before accepting"
        )
    raise ToolError(f"The user has not confirmed `{action}`: nothing was done{why}")
