"""Runs the buggy server and starts it again after a "reboot", like a device coming back up.

Exit code 75 is a reboot: after ``--restart-delay`` seconds the server starts again on the same
port. Any other exit is a crash; the supervisor logs it and stops with the server's exit code.
The first line on stdout is the server's ``listening 127.0.0.1 <port>``.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path

SERVER = Path(__file__).with_name("buggy_server.py")
EXIT_REBOOT = 75


def log(text: str) -> None:
    print(f"supervisor: {text}", file=sys.stderr, flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=0, help="port on 127.0.0.1 (default: any free one)")
    parser.add_argument("--bugs", default="", help="planted bugs to switch on, e.g. ABC (default: none)")
    parser.add_argument("--restart-delay", type=float, default=3.0, help="seconds a reboot takes (3)")
    args = parser.parse_args()

    port = args.port
    try:
        while True:
            command = [sys.executable, str(SERVER), "--port", str(port), "--bugs", args.bugs]
            with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as server:
                line = server.stdout.readline()
                print(line, end="", flush=True)
                if line.startswith("listening "):
                    port = int(line.split()[-1])
                code = server.wait()
            if code != EXIT_REBOOT:
                log(f"server exited with {code}; not restarting")
                return code
            log(f"server rebooting; back in {args.restart_delay:g} s")
            time.sleep(args.restart_delay)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
