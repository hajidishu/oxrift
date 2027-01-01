#!/usr/bin/env python3
"""Run a command on a pseudo-terminal, feed DRILL_INPUT when a prompt appears,
and print the captured terminal output. Used by install_drill.sh to verify that
the installer reads the secret with hidden input (no echo)."""
import os
import pty
import select
import sys
import time

if len(sys.argv) < 2:
    print("usage: pty_hidden_input.py command [args...]", file=sys.stderr)
    sys.exit(2)
secret = os.environ.get("DRILL_INPUT", "")
pid, fd = pty.fork()
if pid == 0:
    os.execvpe(sys.argv[1], sys.argv[1:], os.environ)
output = bytearray()
sent = False
status = None
deadline = time.time() + 120
while time.time() < deadline:
    ready, _, _ = select.select([fd], [], [], 0.2)
    if ready:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            chunk = b""
        if not chunk:
            break
        output.extend(chunk)
    if not sent and b"\xe5\xaf\x86\xe9\x92\xa5" in output:
        # Prompt is printed with read -s; wait briefly so echo is disabled.
        time.sleep(0.2)
        os.write(fd, secret.encode() + b"\n")
        sent = True
    try:
        done, raw = os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        status = 0
        break
    if done == pid:
        status = os.waitstatus_to_exitcode(raw)
        # Drain remaining output.
        while True:
            ready, _, _ = select.select([fd], [], [], 0.1)
            if not ready:
                break
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            output.extend(chunk)
        break
if status is None:
    try:
        _, raw = os.waitpid(pid, 0)
        status = os.waitstatus_to_exitcode(raw)
    except ChildProcessError:
        status = 0
sys.stdout.buffer.write(bytes(output))
sys.stdout.buffer.flush()
sys.exit(status)
