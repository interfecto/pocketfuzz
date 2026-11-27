"""Stands in for the root relay in tests: it speaks the relay's events and commands, and touches
no bridge. Every few milliseconds, while it is allowed to, it "changes a packet": it changes the
TLV server's ECHO message the way the relay would, sends that to the target on a connection of its
own, and reports it. The commands it gets go to its error output, which the campaign keeps as
relay.log.

``FAKE_RELAY=broken`` makes it fail before it is ready, like a relay that can't bridge the ports,
and ``FAKE_RELAY=untidy`` makes it fail at the end, like one that couldn't set the network back.
"""

import json
import os
import select
import socket
import sys

from pocketfuzz.mutate import make_change

ECHO = bytes.fromhex("020005") + b"hello"
PACE = 0.02  # seconds between two changed packets


def emit(kind, **fields):
    print(json.dumps({"event": kind, **fields}), flush=True)


def main():
    host, _, port = sys.argv[3].rpartition(":")
    seed = int(sys.argv[sys.argv.index("--seed") + 1])
    mode = os.environ.get("FAKE_RELAY")
    if mode == "broken":
        sys.exit("RuntimeError: no link on end1")
    emit("ready")
    number, allowed = 0, 0  # held, as the campaign starts the relay
    while True:
        if select.select([sys.stdin], [], [], PACE)[0]:
            lines = os.read(sys.stdin.fileno(), 4096).splitlines()
            if not lines:
                break
            for line in lines:
                print(line.decode(), file=sys.stderr, flush=True)
                allowed = int(line.split()[1])
                emit("allowed", changes=allowed)
        elif allowed:
            number, allowed = number + 1, allowed - 1
            change = make_change(seed, number, ECHO)
            try:
                with socket.create_connection((host, int(port)), timeout=0.5) as conn:
                    conn.sendall(change.after)
            except OSError:
                pass  # the target is down; the campaign's probe finds that out
            emit("changed", **change.to_json())
    emit("stopped", packets=number, changed=number)
    if mode == "untidy":
        sys.exit("RuntimeError: nmcli device set end0 managed yes: Error: not running")


if __name__ == "__main__":
    main()
