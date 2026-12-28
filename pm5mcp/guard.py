# SPDX-License-Identifier: GPL-3.0-or-later
"""Runs a program, and kills it if the server dies first: guard.py <pid of the server> <program>...

It has to lead a process group of its own, as it kills all of it. Standard library only.
"""

import os
import signal
import subprocess
import sys

server, *command = sys.argv[1:]
program = subprocess.Popen(command)
while program.returncode is None:
    try:
        program.wait(0.5)
    except subprocess.TimeoutExpired:
        if os.getppid() != int(server):
            os.killpg(0, signal.SIGKILL)
if program.returncode < 0:
    print(f"[!!] The client crashed: {signal.Signals(-program.returncode).name}", flush=True)
sys.exit(program.returncode % 256)
