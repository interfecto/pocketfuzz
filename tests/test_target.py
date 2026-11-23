import contextlib
import errno
import socket
import struct
import threading
import time
import unittest

from pocketfuzz.session import RECV, SEND, Message
from pocketfuzz.target import (
    CLOSED,
    NO_REPLY,
    OK,
    REFUSED,
    RESET,
    UNREACHABLE,
    Target,
    TargetError,
    _status,
    replay,
)

from .helpers import LocalServer, closer, echo, silent


class ParseTest(unittest.TestCase):
    def test_ipv4_and_ipv6(self):
        self.assertEqual(Target.parse("192.168.1.40:554"), Target("192.168.1.40", 554, "tcp"))
        self.assertEqual(Target.parse("[fd00::1]:80", "udp"), Target("fd00::1", 80, "udp"))
        self.assertEqual(str(Target("fd00::1", 80)), "[fd00::1]:80")
        self.assertEqual(str(Target("10.0.0.1", 80)), "10.0.0.1:80")

    def test_refuses_more_than_one_host(self):
        targets = (
            "224.0.0.1:80", "255.255.255.255:80", "0.0.0.0:80",
            "[ff02::1]:80", "[::]:80", "[::ffff:239.1.2.3]:80",
        )
        for text in targets:
            with self.subTest(text=text), self.assertRaises(TargetError):
                Target.parse(text)

    def test_refuses_names_and_bad_input(self):
        targets = (
            "localhost:80", "10.0.0.1", "10.0.0.1:x", "10.0.0.1:0",
            "10.0.0.1:70000", "fd00::1:80", "10.0.0.1:²",
        )
        for text in targets:
            with self.subTest(text=text), self.assertRaises(TargetError):
                Target.parse(text)

    def test_link_local_needs_an_interface(self):
        with self.assertRaisesRegex(TargetError, "interface"):
            Target.parse("[fe80::1]:80")
        self.assertEqual(str(Target.parse("[fe80::1%eth0]:80")), "[fe80::1%eth0]:80")

    def test_refuses_unknown_transport(self):
        with self.assertRaises(TargetError):
            Target("10.0.0.1", 80, "sctp")


MESSAGES = (Message(SEND, b"hi"), Message(RECV, b"hi"))


class ReplayTest(unittest.TestCase):
    def serve(self, handler):
        server = LocalServer(handler)
        self.addCleanup(server.close)
        return server.target

    def test_ok(self):
        result = replay(self.serve(echo), MESSAGES, 1.0)
        self.assertEqual((result.status, result.reached, result.replies), (OK, 2, (b"hi",)))

    def test_no_reply(self):
        result = replay(self.serve(silent), MESSAGES, 0.1)
        self.assertEqual((result.status, result.reached), (NO_REPLY, 2))

    def test_answer_in_pieces_is_read_whole(self):
        def split(conn):
            conn.recv(1024)
            conn.sendall(b"he")
            time.sleep(0.01)
            conn.sendall(b"llo")
            conn.recv(1024)
            conn.sendall(b"second")

        messages = (
            Message(SEND, b"a"), Message(RECV, b"hello"), Message(SEND, b"b"), Message(RECV, b"second")
        )
        result = replay(self.serve(split), messages, 1.0)
        self.assertEqual((result.status, result.replies), (OK, (b"hello", b"second")))

    def test_slow_answer_is_cut_at_the_timeout(self):
        def drip(conn):
            conn.recv(1024)
            with contextlib.suppress(OSError):  # the client stops listening at its timeout
                for _ in range(40):
                    conn.sendall(b"x")
                    time.sleep(0.03)

        started = time.monotonic()
        result = replay(self.serve(drip), (Message(SEND, b"a"), Message(RECV, bytes(1000))), 0.3)
        self.assertEqual(result.status, OK)
        self.assertLess(time.monotonic() - started, 0.6)

    def test_answer_before_a_reset_is_kept(self):
        def answer_then_reset(conn):
            conn.recv(1024)
            conn.sendall(b"HTTP/1.1 200")
            time.sleep(0.02)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # close with RST

        messages = (Message(SEND, b"a"), Message(RECV, bytes(100)))
        result = replay(self.serve(answer_then_reset), messages, 1.0)
        self.assertEqual((result.status, result.replies), (OK, (b"HTTP/1.1 200",)))

    def test_closed(self):
        self.assertEqual(replay(self.serve(closer), MESSAGES, 1.0).status, CLOSED)

    def test_refused(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        result = replay(Target("127.0.0.1", port), MESSAGES, 1.0)  # the port is closed now
        self.assertEqual((result.status, result.reached), (REFUSED, 0))

    def test_udp_refused_and_no_reply(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            target = Target("127.0.0.1", sock.getsockname()[1], "udp")
            self.assertEqual(replay(target, MESSAGES, 0.1).status, NO_REPLY)
        self.assertEqual(replay(target, MESSAGES, 0.5).status, REFUSED)

    def test_udp_ok(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            target = Target("127.0.0.1", sock.getsockname()[1], "udp")

            def answer():
                data, peer = sock.recvfrom(1024)
                sock.sendto(data, peer)

            thread = threading.Thread(target=answer)
            thread.start()
            result = replay(target, MESSAGES, 1.0)
            thread.join()
        self.assertEqual((result.status, result.replies), (OK, (b"hi",)))



class StatusTest(unittest.TestCase):
    def test_socket_errors(self):
        self.assertEqual(_status(TimeoutError(), on_timeout=NO_REPLY), NO_REPLY)
        self.assertEqual(_status(ConnectionRefusedError(), on_timeout=NO_REPLY), REFUSED)
        self.assertEqual(_status(BrokenPipeError(), on_timeout=NO_REPLY), RESET)
        self.assertEqual(_status(OSError(errno.EPROTOTYPE, "torn down"), on_timeout=NO_REPLY), RESET)
        self.assertEqual(_status(OSError(errno.ENETDOWN, "link down"), on_timeout=NO_REPLY), UNREACHABLE)
        with self.assertRaises(OSError):
            _status(OSError(errno.EMFILE, "too many open files"), on_timeout=NO_REPLY)


if __name__ == "__main__":
    unittest.main()
