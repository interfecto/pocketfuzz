"""The relay for real, in the lab's network namespaces (tests/lab.py)."""

import json
import signal
import socket
import subprocess
import sys
import threading
import time

from .lab import PORT, PORTS, ROOT, WAIT, F, LabCase, T, in_the_lab, inside, ip, output

RELAY = ["ip", "netns", "exec", "pf-f", sys.executable, "-m", "pocketfuzz.relay", *PORTS]


class Relay:
    """``python3 -m pocketfuzz.relay`` in pf-f, and the events it prints."""

    def __init__(self, *args):
        pipe = subprocess.PIPE
        self.process = subprocess.Popen([*RELAY, *args], cwd=ROOT, stdin=pipe, stdout=pipe, text=True)
        self.events = []
        threading.Thread(target=self._read, daemon=True).start()
        try:
            self.wait_for("ready")
        except AssertionError:
            self.stop(signal.SIGKILL)
            raise

    def _read(self):
        with self.process.stdout as lines:
            for line in lines:
                self.events.append(json.loads(line))

    def wait_for(self, kind):
        deadline = time.monotonic() + WAIT
        while time.monotonic() < deadline:
            found = [event for event in self.events if event["event"] == kind]
            if found:
                return found
            time.sleep(0.02)
        raise AssertionError(f"no {kind} event; got {self.events}")

    def allow(self, changes):
        answers = len([event for event in self.events if event["event"] == "allowed"])
        self.process.stdin.write(f"allow {changes}\n")
        self.process.stdin.flush()
        deadline = time.monotonic() + WAIT
        while len([event for event in self.events if event["event"] == "allowed"]) == answers:
            assert time.monotonic() < deadline, "no answer to allow"
            time.sleep(0.02)

    def stop(self, sig=signal.SIGTERM):
        if self.process.poll() is None:
            self.process.send_signal(sig)
            self.process.wait(WAIT)
        self.process.stdin.close()


@in_the_lab
class RelayLabTest(LabCase):
    def setUp(self):
        super().setUp()
        self.relay = None

    def tearDown(self):
        if self.relay:
            self.relay.stop(signal.SIGKILL)

    def start(self, *args):
        self.relay = Relay(f"{T}:{PORT}", "--seed", "1", *args)
        return self.relay

    def test_traffic_passes_unchanged(self):
        relay = self.start("--every", "0")
        got = self.serve_tcp()
        self.assertEqual(self.talk_tcp(b"hello inline"), b"hello inline")
        self.assertEqual(got, [b"hello inline"])
        relay.stop()
        stopped = relay.wait_for("stopped")[0]
        self.assertGreater(stopped["packets"], 0)
        self.assertEqual(stopped["changed"], 0)

    def test_other_traffic_is_not_queued(self):
        relay = self.start("--every", "1")
        got = self.serve_tcp(PORT + 1)
        self.assertEqual(self.talk_tcp(b"hello other", PORT + 1), b"hello other")
        self.assertEqual(got, [b"hello other"])
        relay.stop()
        self.assertEqual(relay.wait_for("stopped")[0]["packets"], 0)

    def test_the_target_gets_the_changed_payload(self):
        relay = self.start("--every", "1")
        got = self.serve_tcp()
        self.talk_tcp(b"hello inline")
        changed = relay.wait_for("changed")[0]
        self.assertEqual(changed["before"], b"hello inline".hex())
        self.assertEqual(got, [bytes.fromhex(changed["after"])])
        self.assertNotEqual(got, [b"hello inline"])

    def test_a_changed_udp_datagram_arrives(self):
        relay = self.start("--udp", "--every", "1")
        with inside("pf-t"):
            server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            server.bind((T, PORT))
        with inside("pf-a"):
            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        with server, client:
            server.settimeout(WAIT)
            client.sendto(b"hello datagram", (T, PORT))
            data = server.recv(4096)  # a wrong checksum would make the target's kernel drop it
        changed = relay.wait_for("changed")[0]
        self.assertEqual(data, bytes.fromhex(changed["after"]))
        self.assertNotEqual(data, b"hello datagram")

    def test_a_broadcast_is_left_alone(self):
        self.relay = Relay("10.9.0.255:7000", "--udp", "--every", "1")
        with inside("pf-t"):
            server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            server.bind(("", PORT))
        with inside("pf-a"):
            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        with server, client:
            server.settimeout(WAIT)
            client.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            # Sent once, right after "ready": the relay waited until the bridge forwards.
            client.sendto(b"hello everyone", ("10.9.0.255", PORT))
            self.assertEqual(server.recv(4096), b"hello everyone")
        self.relay.stop()
        self.assertEqual(self.relay.wait_for("stopped")[0]["packets"], 0)

    def test_it_changes_only_as_many_packets_as_it_is_allowed(self):
        relay = self.start("--every", "1", "--hold")

        def arrives(message):
            got = self.serve_tcp()
            self.talk_tcp(message)
            return got[0]

        self.assertEqual(arrives(b"hello held"), b"hello held")
        relay.allow(1)
        self.assertEqual(arrives(b"hello once"), bytes.fromhex(relay.wait_for("changed")[0]["after"]))
        self.assertEqual(arrives(b"hello after"), b"hello after")  # the one change is used up
        relay.stop()
        self.assertEqual(relay.wait_for("stopped")[0]["changed"], 1)

    def test_the_device_reaches_the_target_from_its_own_address(self):
        relay = self.start("--every", "1", "--address", F)
        got = self.serve_tcp()
        # What the device sends itself, like its probes, goes out through the bridge, and isn't
        # the traffic between the two others.
        self.assertIn(f"dev pf-br0 src {F.partition('/')[0]}", output("pf-f", "ip", "route", "get", T))
        routes = output("pf-f", "ip", "route").splitlines()  # the target alone, not its network
        self.assertEqual([route.split()[0] for route in routes], [T])
        self.assertEqual(self.talk_tcp(b"hello probe", namespace="pf-f"), b"hello probe")
        self.assertEqual(got, [b"hello probe"])
        relay.stop()
        self.assertEqual(relay.wait_for("stopped")[0]["packets"], 0)

    def test_the_link_stays_up_when_the_relay_dies(self):
        relay = self.start("--every", "1")
        relay.stop(signal.SIGKILL)  # no clean-up: the rule stays, and nothing reads the queue
        got = self.serve_tcp()
        self.assertEqual(self.talk_tcp(b"hello bypass"), b"hello bypass")
        self.assertEqual(got, [b"hello bypass"])

    def test_the_next_run_clears_what_a_killed_one_left(self):
        self.start("--every", "1").stop(signal.SIGKILL)
        self.assertIn("pf-br0", output("pf-f", "ip", "link", "show", "pf-br0"))
        relay = self.start("--every", "1")
        got = self.serve_tcp()
        self.talk_tcp(b"hello again")
        self.assertEqual(got, [bytes.fromhex(relay.wait_for("changed")[0]["after"])])
        relay.stop()
        self.assert_set_back()

    def test_everything_is_set_back(self):
        relay = self.start()
        self.assertIn("pocketfuzz", output("pf-f", "nft", "list", "tables"))
        self.assertIn("master pf-br0", output("pf-f", "ip", "link", "show", PORTS[0]))
        relay.stop()
        relay.wait_for("stopped")
        self.assertEqual(relay.process.returncode, 0)
        self.assert_set_back()

    def test_it_ends_when_its_input_closes(self):
        relay = self.start()
        relay.process.stdin.close()  # as when the program that started it is gone
        self.assertEqual(relay.process.wait(WAIT), 0)
        relay.wait_for("stopped")
        self.assert_set_back()

    def test_a_port_that_does_not_exist_is_an_error(self):
        command = [*RELAY[:-1], "pf-end9", f"{T}:{PORT}"]
        relay = subprocess.run(command, cwd=ROOT, input="", capture_output=True, text=True, timeout=30)
        self.assertEqual(relay.returncode, 1)
        error = relay.stderr.strip().splitlines()[-1]
        command = "ip link set pf-end9 master pf-br0 up"
        self.assertEqual(error, f'RuntimeError: {command}: Cannot find device "pf-end9"')
        self.assert_set_back()

    def test_a_port_without_a_link_is_an_error(self):
        ip("-n", "pf-t", "link", "set", "eth0", "down")
        command = [*RELAY, f"{T}:{PORT}"]
        relay = subprocess.run(command, cwd=ROOT, input="", capture_output=True, text=True, timeout=30)
        self.assertEqual(relay.returncode, 1)
        self.assertEqual(relay.stderr.strip().splitlines()[-1], "RuntimeError: no link on pf-end1")
        self.assertEqual(json.loads(relay.stdout)["event"], "stopped")
        self.assert_set_back()
