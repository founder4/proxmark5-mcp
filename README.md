# pm5mcp

[![CI](https://github.com/founder4/proxmark5-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/founder4/proxmark5-mcp/actions/workflows/ci.yml)

**Use a Proxmark5 by talking to your AI agent.** A local [MCP](https://modelcontextprotocol.io) server on top of the
[Iceman client](https://github.com/RfidResearchGroup/proxmark3): the agent can identify, read, sniff, emulate and write
RFID and NFC cards, and it has to ask you before doing what could ruin a card or the device.

[Guía en español](README.es.md)

> Use it only with cards and systems that are yours or that you are authorised to test.

## What it looks like
> **You:** What is this tag, and what does it hold?

The agent runs `pm5_identify`, `pm5_dump` and `pm5_map`, and shows you the whole memory (made-up data here):

```
page  | data        | locked | password | notes
------+-------------+--------+----------+-------------------------------------
0     | 04 11 22 BF | yes    | -        | UID
1     | 33 44 55 66 | yes    | -        | UID
2     | 44 48 00 00 | -      | -        | static locks
3     | E1 10 12 00 | -      | -        | capability container
4     | 03 10 D1 01 | -      | -        |
5     | 0C 55 04 65 | -      | -        |
6     | 78 61 6D 70 | -      | -        |
7     | 6C 65 2E 63 | -      | -        |
8     | 6F 6D FE 00 | -      | -        |
9-15  | 00 00 00 00 | -      | -        | empty
16-39 | 00 00 00 00 | -      | write    | empty
40    | 00 00 00 00 | -      | write    | dynamic locks
41    | 04 00 00 10 | -      | write    | configuration: password from page 16
42    | 05 00 00 00 | -      | write    | access: 5 password attempts
43    | ** ** ** ** | -      | write    | password
44    | ** ** 00 00 | -      | write    | PACK
```

> **Agent:** It is an NTAG213 with a link to example.com. From page 16 on, writing takes a password.

Other things to ask for:
- "Is my Proxmark charged and up to date?"
- "Listen while I hold the card to the reader, and tell me which pages it reads."
- "Write 01020304 to page 6 and check it."
- "Which commands are there for T5577 tags?"

## Why not just give the agent a terminal
- **It asks before doing harm.** Each of the client's 1,100+ commands has a risk level, and the question goes to you, not
  to the agent.
- **Keys stay out of the chat.** They are hidden in the answers unless you ask for them. The saved files are complete.
- **It says what it does not know.** The client fills what it could not read with zeros or `FF`; here it is marked as
  missing or doubtful.
- **It shares the device.** The port is released after 20 seconds without use, so you can go back to your usual client.

## Install
You need:
- A **Proxmark5** with Iceman firmware, on **macOS or Linux**. Proxmark3 models have not been tried, and the firmware
  tools are only for the Proxmark5.
- **Python 3.11** or later.
- An MCP client that supports *elicitation*, such as Claude Code. Without it, whatever needs your confirmation is refused.

**1. Build the Proxmark3 client** with Python support, following its guide for
[the Proxmark5](https://github.com/RfidResearchGroup/proxmark3/blob/master/doc/md/PM5_Start_Here/Getting_Started_With_PM5.md).
To check it, this has to say `Python script support..... present`:
```bash
/path/to/proxmark3/client/proxmark3 -c "hw version"
```

**2. Install the server:**
```bash
git clone https://github.com/founder4/proxmark5-mcp.git && cd proxmark5-mcp
python3 -m venv .venv && .venv/bin/pip install .
```

**3. Add it to your MCP client.** In Claude Code:
```bash
claude mcp add --scope user pm5 -e PM5MCP_REPO=/path/to/proxmark3 -- "$PWD/.venv/bin/python" -m pm5mcp.server
```
In others, usually:
```json
{
  "mcpServers": {
    "pm5": {
      "command": "/path/to/proxmark5-mcp/.venv/bin/python",
      "args": ["-m", "pm5mcp.server"],
      "env": { "PM5MCP_REPO": "/path/to/proxmark3" }
    }
  }
}
```

**4. Connect the Proxmark, switched on, and ask:** "What is the status of my Proxmark?"

## Tools
| Tool | What for |
|---|---|
| `pm5_status` | Versions, battery, module, FPGA, warnings and antennas |
| `pm5_identify` · `pm5_dump` | Identify a card and save its content |
| `pm5_map` | Draw the memory of a saved card: what was read, what is missing, keys and permissions |
| `pm5_sniff` · `pm5_trace` | Listen to reader ↔ card, save the trace and analyse it |
| `pm5_write_ntag` | Write NTAG pages, with a backup first and verification after |
| `pm5_emulate` | Emulate a card from a dump |
| `pm5_commands` · `pm5_run` | Search the client's commands, with their help and risk, and run any of them |
| `pm5_task` | Check or stop what is running |
| `pm5_firmware` | Back up, compare and build the firmware |
| `pm5_flash` · `pm5_dfu` | Flash by parts, and recover. **Experimental: only flashing the `os` has been tried on a real device** |
| `pm5_prepare_re` | Prepare a firmware backup for Ghidra, for example through [REA](https://github.com/morluto/rea) |

## What asks for confirmation
| It asks | It does not ask |
|---|---|
| Erasing a card | Reading, sniffing and emulating |
| Locks, keys, counters and configuration | **Ordinary writes**: cloning to a tag, writing data blocks, changing the UID of a magic card, and restoring some kinds of dump |
| Raw commands that are not known reads, scripts and unclassified commands | Flashing `os` and `fpga` |
| Flashing `bootrom` or `module`, flashing over a firmware that this client cannot read, and DFU recovery | |

**Ordinary writes replace what the card had.** Only `pm5_write_ntag` saves it first: for the rest, ask for a dump before.

Blocked: `quit`, `exit`, `ws`, `mqtt` (it sends data out), `smart ccid`, and those that have their own tool.

It is a safety net against mistakes, not a guarantee: the risk levels come from rules, and a wrong one is possible.

## Settings
Environment variables, all optional except for telling it where the client is:

| Variable | What for | Default |
|---|---|---|
| `PM5MCP_REPO` | Built Proxmark3 source tree | `repos/proxmark3` in the workspace |
| `PM5MCP_CLIENT` | `proxmark3` executable, if you do not have the source tree | The one in the source tree, or in `PATH` |
| `PM5MCP_ROOT` | Workspace: `captures/`, `firmware/` and `logs/` | `~/pm5mcp` |
| `PM5MCP_WIRELESS` | What to use when there is no Proxmark over USB: `tcp:Proxmark5.local` or `ble:Proxmark5` | — |
| `PM5MCP_PORT` | Fixed port, wireless or not | The only Proxmark over USB |
| `PM5MCP_IDLE` | Seconds without use before the port is released | 20 |
| `PM5MCP_CACHE` | Command list and port locks | `~/.cache/pm5mcp` |
| `PM5MCP_NO_USB` | With value `1`, work as if none were connected | — |

## Without a cable
With the battery module, it also works over Wi-Fi and Bluetooth. Set the Proxmark up once, with the cable and your usual
client:
- **Wi-Fi:** `pm5 bwm wifi on --ssid Home --pwd secret`. Nothing protects it: anybody on that network can use the Proxmark.
- **Bluetooth:** `pm5 bwm ble pairing --on -k <6 digits>` and pair it with the computer. Without that, anybody nearby can
  use it.

Then set `PM5MCP_WIRELESS`. With the cable in, USB is still used. `pm5_status` says which connection is in use.
- **Over the air it only takes one client**: close the others.
- **On macOS, Bluetooth depends on the program that starts the server.** From Claude Code, macOS closes the client: use
  Wi-Fi there.
- **Over Wi-Fi, a download can have a gap** filled with zeros, without the client noticing. For a dump that matters, use the
  cable, or save it twice and compare.
- **Setting the module's name leaves it without Wi-Fi and Bluetooth** until you connect the cable and run `hw reset`, with
  the firmware of 28 December 2026 (`029c9b0`).
- Backing up the firmware, and flashing the `bootrom` or the `module`, need the cable.

## Good to know
- **`captures/`, `firmware/` and `logs/` can hold keys** and data unique to your device: do not publish them.
- **Keys are hidden by patterns**, which cover the known formats, not all of them.
- **ISO 15693 and iCLASS sniffs only stop with the button**, as the firmware does not look at USB meanwhile. The same goes
  for `lf em 4x50 brute`, `lf em 4x50 chk` and `lf hitag crack2`. Give it **one short press**: holding it starts the
  standalone mode, and a double press switches it off.
- **If the Proxmark hangs**, unplug everything from it, hold the button for more than 6 seconds and let go.
  It can happen if you leave the field on with `-k`, use a command of another protocol and go on with the first one: turn
  it on again with `-a` or `-s`. Also if a Flipper Zero sends it commands at the same time. The firmware
  [supports neither](https://github.com/RfidResearchGroup/proxmark3/pull/4224).
- **NTAG clones of other makers** are not known to the client: `pm5_dump` cannot save their last pages, and says so in
  `warning`. `pm5_write_ntag` does reach them.
- **To protect an NTAG**, give `pm5_write_ntag` the password, the PACK and the configuration together: it writes them in a
  safe order.
- **After updating the Proxmark3 source**, `pm5_firmware(action="build")` builds from scratch. If it fails, there is no
  client until a build succeeds.

## Status
| | |
|---|---|
| **Tried with a device** | Proxmark5 with battery module, on macOS, with the Proxmark3 version of 22 December 2026 (`2b427737a`). Over Wi-Fi and Bluetooth, with that of 28 December (`029c9b0`) and no cards |
| **Tried with real cards** | Reading an NTAG213 and a MIFARE Classic EV1; putting, changing and removing the password of an NTAG213 clone; emulating an NTAG213 for a Flipper Zero |
| **Tests without a device** | They pass on macOS and Linux, also with the Proxmark3 version of 26 December 2026 (`6e3b6d9`) |
| **Tried flashing** | The `os` of that Proxmark5, over the same version (`029c9b0`, 28 December 2026) |
| **Not tried yet** | Flashing the other parts or over another protocol, or over the air, DFU recovery, reading cards over the air, a device on Linux, and Proxmark3 models |

Problems and results with other devices or cards are welcome in the
[issues](https://github.com/founder4/proxmark5-mcp/issues). Remove keys and UIDs first.

## Contributing
[CONTRIBUTING.md](CONTRIBUTING.md) explains how it works inside and how to run the tests. What this project has found in
the Proxmark3 client goes upstream, which has already taken in
[#4188](https://github.com/RfidResearchGroup/proxmark3/pull/4188),
[#4201](https://github.com/RfidResearchGroup/proxmark3/pull/4201) and
[part](https://github.com/RfidResearchGroup/proxmark3/commit/ed5ca36601729188fa5310c2689f35359fd88aa1) of
[#4224](https://github.com/RfidResearchGroup/proxmark3/pull/4224).

## Licence
[GPL-3.0-or-later](LICENSE), like the Proxmark3 client, inside which part of this server runs. It is not affiliated with
the Proxmark project.
