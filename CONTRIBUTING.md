# Contributing

## Development
```bash
.venv/bin/pip install -e '.[dev]'
.venv/bin/ruff format && .venv/bin/ruff check && .venv/bin/mypy
.venv/bin/pytest -n auto      # no device; what needs the built client or firmware is skipped without them
.venv/bin/pytest -m hardware  # with the Proxmark connected and no cards on it; it does not flash or write to cards
```
With an editable install, if the folder that holds this one also has `repos/proxmark3`, that folder is the workspace, and
not `~/pm5mcp`.

Do not put data from real cards in the tests, not even UIDs: make it up.

**To change how a command is classified**, edit `risk_rules.py`: a table entry is usually enough. If in doubt, let it ask.
After updating the client, `pm5_firmware(action="build")` lists the new commands that are not classified yet. Meanwhile,
they ask for confirmation.

## How it works
| Part | What it does |
|---|---|
| `server.py`, `app.py`, `tools/` | The MCP server and its tools, by area: commands, cards, sniffing and firmware |
| `engine.py`, `session.py`, `ports.py` | The only ones that open the Proxmark: one session, one command at a time |
| `worker.py` | Runs inside the client and passes the commands on |
| `scripts.py`, `guard.py`, `live.py` | Running the scripts of the client, each in a client of its own |
| `catalog.py`, `options.py` | Which commands exist, and what their arguments ask for |
| `risk.py`, `risk_rules.py` | How much harm a command can do: the logic, and the tables it uses |
| `permission.py`, `redact.py`, `audit.py` | Asking the user, hiding keys, and keeping a record |
| `cardmap.py`, `ntag.py`, `traces.py` | What cards hold: drawing it, writing it with verification, and reading conversations |
| `firmware.py`, `dfu.py`, `elf.py`, `re_bridge.py` | Backup, build, flash, recovery and preparation for Ghidra |
| `config.py`, `files.py`, `inputs.py`, `output.py`, `status.py` | Settings, saved files, checking what comes in and shaping what goes out |

### Session
- It is released when idle, and a lock in the cache folder keeps two servers apart. If the server dies, the client closes
  by itself, unless it is flashing.
- Dumping and flashing the firmware write their output to `logs/` and go on to the end even if the server dies. They cannot
  be stopped.
- `script run` does not go through the session, because Python and `.cmd` scripts do not work inside the worker. The
  session is closed, and what it had loaded is lost.
- If another program has the port open, it waits up to 12 s and then says which one it is.
- Local commands and trace analysis work without the Proxmark connected.

### Commands and risk
- The command list comes from the client itself, and is rebuilt if the client changes.
- Commands need their exact name, because the client accepts abbreviations that would dodge the risk check. Arguments are
  parsed as the client does (`--loa` works as `--load`), and in commands with rules, what is not understood asks.
- Writing a block is checked against the blocks that only hold user data on that card. Any other block asks.

### Files and keys
- Files saved without a path go to `captures/`, not to the home folder, and never overwrite. The user's client preferences
  are not changed.
- Sniffs are saved in `captures/unsorted/` as soon as they end, and move to their folder when collected.
- `pm5_write_ntag` writes the password and the PACK before what turns them on, and the locks last. As the tag never shows
  those two, it checks them by authenticating.
- `logs/pm5mcp.jsonl` records what changes something, without keys.
