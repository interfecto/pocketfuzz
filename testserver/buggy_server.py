"""A deliberately buggy TLV server on 127.0.0.1, for testing pocketfuzz.

Each message is ``type (u8) | length (u16, big-endian) | payload``. The server answers every
message with one of the same type:

    1 HELLO -> "hello"      2 ECHO -> the payload      3 STORE -> "stored"

and any other type with type 0, "unknown type". It serves one connection at a time, so a hang
blocks every client, like a stuck device.

Planted bugs, switched on with ``--bugs``:

    A  crash   a connection that ends inside a STORE's payload (before all the bytes its
               length announces) ends the process (exit 1)
    B  hang    a payload that holds the bytes ff ff stops the server for good
    C  reboot  a type with the top bit set ends the process with exit code 75; the supervisor
               starts it again after a delay, like a device coming back from a reboot
"""

from __future__ import annotations

import argparse
import socket
import sys
import threading

HOST = "127.0.0.1"  # never anything else: this server is a local test target only
HELLO, ECHO, STORE, ERROR = 1, 2, 3, 0
HEADER = 3
HANG_MARKER = b"\xff\xff"
EXIT_CRASH = 1
EXIT_REBOOT = 75
IDLE_TIMEOUT = 10.0  # seconds a silent client may hold the server


def frame(kind: int, payload: bytes) -> bytes:
    return bytes([kind]) + len(payload).to_bytes(2, "big") + payload


def answer(kind: int, payload: bytes, bugs: str) -> bytes:
    if "B" in bugs and HANG_MARKER in payload:
        threading.Event().wait()  # blocks forever without using the CPU
    if "C" in bugs and kind & 0x80:
        print("reboot: type with the top bit set", file=sys.stderr, flush=True)
        raise SystemExit(EXIT_REBOOT)
    if kind == HELLO:
        return frame(HELLO, b"hello")
    if kind == ECHO:
        return frame(ECHO, payload)
    if kind == STORE:
        return frame(STORE, b"stored")
    return frame(ERROR, b"unknown type")


def handle(conn: socket.socket, bugs: str) -> None:
    buffer = b""
    while True:
        try:
            chunk = conn.recv(4096)
        except OSError:  # idle timeout or reset
            return
        if not chunk:
            if "A" in bugs and len(buffer) >= HEADER and buffer[0] == STORE:
                print("crash: the connection ended inside a STORE", file=sys.stderr, flush=True)
                raise SystemExit(EXIT_CRASH)
            return
        buffer += chunk
        while len(buffer) >= HEADER:
            length = int.from_bytes(buffer[1:HEADER], "big")
            if len(buffer) < HEADER + length:
                break
            kind, payload = buffer[0], buffer[HEADER : HEADER + length]
            buffer = buffer[HEADER + length :]
            try:
                conn.sendall(answer(kind, payload, bugs))
            except OSError:
                return


def serve(port: int, bugs: str) -> None:
    with socket.create_server((HOST, port)) as server:
        print(f"listening {HOST} {server.getsockname()[1]}", flush=True)
        while True:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(IDLE_TIMEOUT)
                handle(conn, bugs)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=0, help="port on 127.0.0.1 (default: any free one)")
    parser.add_argument("--bugs", default="", help="planted bugs to switch on, e.g. ABC (default: none)")
    args = parser.parse_args()
    try:
        serve(args.port, args.bugs.upper())
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
