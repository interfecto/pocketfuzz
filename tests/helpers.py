"""Local test targets: in-process socket servers and the supervised buggy server."""

import contextlib
import os
import signal
import socket
import subprocess
import sys
import threading
from pathlib import Path

from pocketfuzz.target import Target

ROOT = Path(__file__).resolve().parent.parent
TLV_SESSION = ROOT / "testserver" / "tlv-session.json"
SUPERVISOR = ROOT / "testserver" / "supervisor.py"


class LocalServer:
    """A one-thread TCP server on 127.0.0.1 that runs ``handler(conn)`` per connection."""

    def __init__(self, handler):
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.target = Target("127.0.0.1", self.sock.getsockname()[1])
        self.handler = handler
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                self.handler(conn)

    def close(self):
        self.sock.close()


def echo(conn):
    try:
        while data := conn.recv(1024):
            conn.sendall(data)
    except OSError:
        pass


def silent(conn):
    conn.recv(1024)
    conn.recv(1024)


def closer(conn):
    conn.recv(1024)


class BuggyServer:
    """The buggy TLV server under its supervisor, in its own process group."""

    def __init__(self, bugs, restart_delay=3.0):
        command = [sys.executable, str(SUPERVISOR), "--bugs", bugs, "--restart-delay", str(restart_delay)]
        self.process = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, start_new_session=True
        )
        line = self.process.stdout.readline()
        self.target = Target("127.0.0.1", int(line.split()[-1]))

    def stop(self):
        # The supervisor exits only after its server did, so a finished supervisor leaves nothing.
        # One that finishes just now leaves a group that can't be signalled any more.
        with contextlib.suppress(ProcessLookupError, PermissionError):
            if self.process.poll() is None:
                os.killpg(self.process.pid, signal.SIGTERM)
        self.process.wait()
        self.process.stdout.close()
