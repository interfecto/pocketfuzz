"""Inline campaigns end to end, in the lab's network namespaces (tests/lab.py): a peer in pf-a
keeps talking to a service in pf-t, and ``pocketfuzz inline`` runs in pf-f between them. The
service fails in one of three ways as soon as a message reaches it changed, and comes back two
seconds later."""

import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from pocketfuzz.finding import load_finding

from .lab import PORT, PORTS, ROOT, F, LabCase, T, in_the_lab, inside, ip

MESSAGE = b"READ sensor 7 of unit 12\n"
DOWN = 2.0  # seconds the service stays down
PACE = 0.05  # seconds between two of the peer's messages


@in_the_lab
class InlineLabTest(LabCase):
    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.done = threading.Event()
        self.changed = []  # the changed messages that reached the service

    def spawn(self, work):
        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.done.set)  # runs first

    def tcp_service(self, gone=False):
        """Fails on a changed message, for DOWN seconds: its port closes, as when the service
        died, or (``gone``) its link drops with the port still open, as when the whole host went."""
        while not self.done.is_set():
            with inside("pf-t"):
                server = socket.create_server((T, PORT))
            server.settimeout(0.1)
            with server:
                while not self.done.is_set():
                    try:
                        conn, _ = server.accept()
                    except TimeoutError:
                        continue
                    with conn:
                        data = conn.recv(4096)
                        if data not in (b"", MESSAGE):  # a probe sends nothing
                            self.changed.append(data)
                            if gone:
                                ip("-n", "pf-t", "link", "set", "eth0", "down")
                                self.done.wait(DOWN)
                                ip("-n", "pf-t", "link", "set", "eth0", "up")
                            break
                        conn.sendall(data)
            if not gone:
                self.done.wait(DOWN)

    def udp_service(self):
        """Answers every datagram, until a changed one makes it hang: for DOWN seconds it answers
        nothing, and what came meanwhile is lost, as on a device that restarts."""
        while not self.done.is_set():
            with inside("pf-t"):
                server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                server.bind((T, PORT))
            server.settimeout(0.1)
            with server:
                while not self.done.is_set():
                    try:
                        data, peer = server.recvfrom(4096)
                    except TimeoutError:
                        continue
                    if data != MESSAGE:
                        self.changed.append(data)
                        self.done.wait(DOWN)
                        break
                    server.sendto(data, peer)

    def tcp_peer(self):
        while not self.done.wait(PACE):
            try:
                with inside("pf-a"):
                    conn = socket.create_connection((T, PORT), timeout=0.5)
                with conn:
                    conn.sendall(MESSAGE)
                    conn.recv(4096)
            except OSError:
                pass  # the service is down

    def udp_peer(self):
        with inside("pf-a"):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        with sock:
            while not self.done.wait(PACE):
                try:
                    sock.sendto(MESSAGE, (T, PORT))
                except OSError:
                    pass  # no route while the target is off the network

    def session(self):
        """The peer's message and its answer, for the session probe."""
        path = self.tmp / "session.json"
        messages = [{"dir": "send", "hex": MESSAGE.hex()}, {"dir": "recv", "hex": MESSAGE.hex()}]
        path.write_text(json.dumps({"transport": "udp", "messages": messages}))
        return str(path)

    def command(self, out, *arguments):
        command = ["ip", "netns", "exec", "pf-f", sys.executable, "-m", "pocketfuzz", "inline"]
        command += [*PORTS, f"{T}:{PORT}", "--address", F, "--every", "5", "--seed", "1"]
        command += ["--timeout", "0.3", "--probe-interval", "0.2", "--down-after", "0.6"]
        return [*command, "--max-findings", "2", "--out", str(out), "--yes", *arguments]

    def fuzz(self, *arguments):
        """Runs ``pocketfuzz inline`` in pf-f until it has two findings. Returns them."""
        out = self.tmp / "run"
        command = self.command(out, *arguments)
        run = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=120)
        report = run.stdout + run.stderr + (out / "relay.log").read_text()
        self.assertEqual(run.returncode, 0, report)
        self.assertIn("stopped (max-findings)", run.stdout, report)
        self.assert_set_back()
        findings = [load_finding(path)[0] for path in sorted((out / "findings").iterdir())]
        self.assertEqual(len(findings), 2, report)
        for finding in findings:
            # The relay changed these on their way, and the service got at least one of them.
            self.assertTrue(all(case.before == MESSAGE != case.after for case in finding.cases), report)
            self.assertTrue({case.after for case in finding.cases} & set(self.changed), report)
            self.assertTrue(DOWN - 0.5 < finding.back_after < DOWN + 3, f"back after {finding.back_after} s")
        return findings

    def test_a_service_that_dies(self):
        self.spawn(self.tcp_service)
        self.spawn(self.tcp_peer)
        findings = self.fuzz()
        self.assertEqual([finding.kind for finding in findings], ["service-died", "service-died"])

    def test_a_service_that_hangs(self):
        self.spawn(self.udp_service)
        self.spawn(self.udp_peer)
        findings = self.fuzz("--session", self.session())
        self.assertEqual([finding.kind for finding in findings], ["hang", "hang"])

    def test_a_host_that_goes_away(self):
        self.spawn(lambda: self.tcp_service(gone=True))
        self.spawn(self.tcp_peer)
        findings = self.fuzz()
        self.assertEqual([finding.kind for finding in findings], ["host-gone", "host-gone"])

    def test_ctrl_c_ends_it_in_order(self):
        self.spawn(lambda: self.done.wait())  # a quiet link: nothing to change
        out = self.tmp / "run"
        cli = subprocess.Popen(
            self.command(out, "--every", "0"), cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, start_new_session=True,
        )  # fmt: skip
        with inside("pf-t"):
            server = socket.create_server((T, PORT))  # what the first probe connects to
        with server:
            for line in cli.stdout:
                if line.startswith("fuzzing"):
                    self.assertIn("no packet changed", line)
                if line.startswith("probe: ok"):
                    break
            os.killpg(cli.pid, signal.SIGINT)  # as a terminal does: to everything in the foreground
            rest, errors = cli.communicate(timeout=30)
        self.assertEqual(cli.returncode, 0, rest + errors)
        self.assertIn("stopped (stopped)", rest)
        self.assertEqual((out / "relay.log").read_text(), "")
        self.assert_set_back()


if __name__ == "__main__":
    unittest.main()
