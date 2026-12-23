# pm5mcp

A local MCP server for the **Proxmark5**, built on the [Iceman client](https://github.com/RfidResearchGroup/proxmark3).
It lets an AI agent identify, read, sniff, emulate and write cards, and look after the firmware, while **you** confirm
anything that cannot be undone.

[Guía en español](README.es.md)

> Use it only with cards and systems that are yours or that you are authorised to test.

## Tools
| Tool | What for |
|---|---|
| `pm5_status` | Versions, battery, module, FPGA, warnings and antennas |
| `pm5_commands` | Search the client's 1,000+ commands, with their help and risk |
| `pm5_run` | Run any of them, with a time limit or in the background |
| `pm5_task` | Check or stop what is running, in the background or in a call that has not returned |
| `pm5_identify` · `pm5_dump` | Identify a card and save its content in `captures/` |
| `pm5_map` | Draw the whole memory of a saved card: what was read, what is missing, keys and permissions |
| `pm5_sniff` · `pm5_trace` | Listen to reader ↔ card, save the trace and analyse it |
| `pm5_write_ntag` | Write NTAG pages, with a backup first and verification after |
| `pm5_emulate` | Emulate a card from a dump |
| `pm5_firmware` | Back up, compare and build the firmware |
| `pm5_flash` · `pm5_dfu` | Flash by parts, and recover |
| `pm5_prepare_re` | Prepare the firmware for reverse engineering with REA (Ghidra) |

## Install
You need a **built** `proxmark3` client with Python support, and Python 3.11 or later.
```bash
python3 -m venv .venv && .venv/bin/pip install .
claude mcp add --scope user pm5 -- "$PWD/.venv/bin/python" -m pm5mcp.server
```
For other MCP clients, the command is `.venv/bin/python -m pm5mcp.server` (stdio). The client has to support
*elicitation*: without it, anything that needs confirmation is refused.

| Variable | What for | Default |
|---|---|---|
| `PM5MCP_CLIENT` | `proxmark3` executable | The one in the source tree, or in `PATH` |
| `PM5MCP_REPO` | Built Proxmark3 source tree; only for the firmware tools | `repos/proxmark3` in the workspace |
| `PM5MCP_ROOT` | Workspace: captures, backups and logs | The folder holding `repos/proxmark3`, or `~/pm5mcp` |
| `PM5MCP_PORT` | Fixed port | The only Proxmark over USB |
| `PM5MCP_IDLE` | Seconds without use before the port is released | 20 |
| `PM5MCP_NO_USB` | With value `1`, work as if none were connected | — |

## What asks for confirmation
The MCP client asks the user; the agent cannot answer. It is asked for:
- `bootrom`, `module` and DFU recovery;
- factory data, locks, keys, counters and configuration pages (depending on the tag that is on the antenna);
- raw commands that are not known reads, scripts and unclassified commands.

Blocked: `quit`, `exit`, `ws`, `mqtt` (it sends data out), and those that have their own tool.

It is a safety net against mistakes, not a guarantee: the risk levels come from rules, and a wrong one is possible.

## How it works
| Part | What it does |
|---|---|
| `server.py`, `app.py`, `tools/` | The MCP server and its tools, by area: commands, cards, sniffing and firmware |
| `engine.py`, `session.py`, `ports.py` | The only ones that open the Proxmark: one session, one command at a time |
| `cardmap.py` | Draws the memory of a card from a dump, a key file or a Flipper file |
| `worker.py` | Runs inside the client and passes the commands on |
| `catalog.py`, `options.py` | Which commands exist, and what their arguments ask for |
| `risk.py`, `risk_rules.py` | How much harm a command can do: the logic, and the tables it uses |
| `permission.py`, `redact.py`, `audit.py` | Asking the user, hiding keys, and keeping a record |
| `firmware.py`, `dfu.py`, `elf.py`, `re_bridge.py` | Backup, build, flash, recovery and preparation for Ghidra |

- The session is released when idle, and a lock in `~/.cache/pm5mcp/` keeps two servers apart. If the server dies, the
  client closes by itself, unless it is flashing.
- The command list comes from the client itself and is rebuilt if the client changes. It does not use
  `doc/commands.json`, which misses the first command of each group.
- Commands need their exact name, because the client accepts abbreviations. Arguments are parsed as the client does
  (`--loa` works as `--load`), and in commands with rules, what is not understood asks for confirmation.
- Dumping and flashing write their output to `logs/` and go on to the end even if the server dies. They cannot be stopped.
- `pm5_write_ntag` writes the password and the PACK before what turns them on, and the locks last. As the tag never
  shows those two, it checks them by authenticating.
- Writing a block is checked against the blocks that only hold user data on that card. Any other block asks.
- Local commands and trace analysis work without the Proxmark connected.
- Sniffs are saved as soon as they end, in `captures/unsorted/`; when collected they move to their folder.
- Keys are hidden in the answers **by patterns**: it covers the known formats, not all of them. The files in
  `captures/` are complete. If you want to see the keys, ask the agent for them (`show_keys`).
- The client fills what it could not read with zeros or `FF`. `pm5_map` marks it as missing, or as doubtful when the
  file does not make it clear.
- Files saved without a path go to `captures/`, not to your home folder. Your client preferences are not changed.
- `logs/pm5mcp.jsonl` records what changes something, without keys.

## Good to know
- **ISO 15693 and iCLASS sniffs only stop with the button**: the firmware does not look at USB. Meanwhile the Proxmark
  answers nothing, but it is not frozen. The same goes for `lf em 4x50 brute`, `lf em 4x50 chk` and `lf hitag crack2`.
- Give the button **one short press**. Holding it starts the standalone mode, and a double press switches it off.
- `pm5_dump` says whether the dump is `complete`: with some blocks protected, the client saves what it could read.
- The client does not know the NTAG clones of other makers: `pm5_dump` cannot save their last pages, and says so in
  `warning`. `pm5_write_ntag` does reach them.
- If another program has the port open, it waits up to 12 s and then says which one it is.
- After updating the repository, `pm5_firmware(action="build")` builds from scratch, rebuilds the catalogue and lists new
  commands that are not classified yet. If that build fails, there is no client until one succeeds.
- `captures/`, `firmware/` and `logs/` can hold keys and data unique to your device: do not publish them.

## Status
Tested with a Proxmark5 with battery module on macOS. On Linux the tests that need no device pass; it has not been tried
with one. With real cards: reading an NTAG213 and a MIFARE Classic EV1, and putting a password on an NTAG213 clone,
changing it and taking it off. Not tested yet: flashing any part through these tools, DFU recovery and Bluetooth.

## Development
```bash
.venv/bin/pip install -e '.[dev]'
.venv/bin/ruff format && .venv/bin/ruff check && .venv/bin/mypy
.venv/bin/pytest              # no device; what needs the built client or source tree is skipped without it
.venv/bin/pytest -m hardware  # with the Proxmark connected and no cards on it
```
To change how a command is classified, edit `risk_rules.py`: a table entry is usually enough. If in doubt, let it ask.

## Licence
GPL-3.0-or-later, like the Proxmark3 client, inside which part of this server runs. See [LICENSE](LICENSE).
It is not affiliated with the Proxmark project.
