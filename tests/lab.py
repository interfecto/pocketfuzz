"""The inline lab: three network namespaces joined by veth cables. ``pf-a`` is the device that
talks, ``pf-f`` stands in for Flipper One with its two ports, and ``pf-t`` is the target. These
are the checks of docs/inline-mode.md, section 6, on whatever Linux kernel runs them.

The lab's tests run only with POCKETFUZZ_INLINE_LAB=1, as root on Linux, with ip and nft
installed and Python 3.12 or newer: in a throwaway container (tests/inline-lab.sh), or on the device itself
(docs/device-test.md). They change nothing outside the three namespaces, and delete them after
each test. The two ports aren't called end0 and end1 here, because NetworkManager answers from
every namespace, and on a device it would speak for the real ports of that name.
"""

import os
import socket
import subprocess
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PORTS = ("pf-end0", "pf-end1")
A, T = "10.9.0.1", "10.9.0.2"
F = "10.9.0.3/24"  # the address pf-f can take on its bridge
PORT = 7000
SWITCH = "/proc/sys/net/bridge/bridge-nf-call"
WAIT = 5.0

in_the_lab = unittest.skipUnless(
    os.environ.get("POCKETFUZZ_INLINE_LAB") == "1", "needs POCKETFUZZ_INLINE_LAB=1, root, a throwaway Linux"
)


def ip(*args):
    subprocess.run(["ip", *args], check=True)


def output(namespace, *command):
    return subprocess.run(["ip", "netns", "exec", namespace, *command], capture_output=True, text=True).stdout


@contextmanager
def inside(namespace):
    """Runs the block in ``namespace``; sockets made there stay there."""
    home = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
    there = os.open(f"/run/netns/{namespace}", os.O_RDONLY)
    try:
        os.setns(there, os.CLONE_NEWNET)
        yield
    finally:
        os.setns(home, os.CLONE_NEWNET)
        os.close(there)
        os.close(home)


class LabCase(unittest.TestCase):
    def setUp(self):
        for namespace in ("pf-a", "pf-f", "pf-t"):
            ip("netns", "add", namespace)
            self.addCleanup(ip, "netns", "del", namespace)
        for namespace, port in zip(("pf-a", "pf-t"), PORTS):
            peer = ("type", "veth", "peer", "name", port, "netns", "pf-f")
            ip("link", "add", "eth0", "netns", namespace, *peer)
        for namespace, address in (("pf-a", A), ("pf-t", T)):
            ip("-n", namespace, "addr", "add", f"{address}/24", "brd", "+", "dev", "eth0")
            ip("-n", namespace, "link", "set", "eth0", "up")
        for family in ("iptables", "ip6tables"):  # off for the namespace: the relay's bridge has its own
            switch_off = f"echo 0 > {SWITCH}-{family}"
            subprocess.run(["ip", "netns", "exec", "pf-f", "sh", "-c", switch_off], check=True)

    def serve_tcp(self, port=PORT):
        """A TCP server in pf-t that echoes one message; the bytes it got come back in a list."""
        with inside("pf-t"):
            server = socket.create_server((T, port))
        got = []

        def serve():
            with server, server.accept()[0] as conn:
                data = conn.recv(4096)
                got.append(data)
                conn.sendall(data)

        threading.Thread(target=serve, daemon=True).start()
        return got

    def talk_tcp(self, data, port=PORT, namespace="pf-a"):
        with inside(namespace):
            client = socket.create_connection((T, port), timeout=WAIT)
        with client:
            client.sendall(data)
            return client.recv(4096)

    def assert_set_back(self):
        """Nothing of the relay is left in pf-f."""
        self.assertEqual(output("pf-f", "nft", "list", "tables"), "")
        self.assertEqual(output("pf-f", "ip", "link", "show", "pf-br0"), "")
        self.assertNotIn("master", output("pf-f", "ip", "link", "show", PORTS[0]))
        self.assertEqual(output("pf-f", "cat", f"{SWITCH}-iptables"), "0\n")
