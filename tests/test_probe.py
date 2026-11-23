import socket
import unittest

from pocketfuzz.probe import ConnectProbe, make_probe
from pocketfuzz.session import RECV, SEND, Message, Session
from pocketfuzz.target import Target

from .helpers import LocalServer, closer, echo

SESSION = Session("tcp", (Message(SEND, b"hi"), Message(RECV, b"hi")))


def http_ok(conn):
    conn.recv(1024)
    conn.sendall(b"HTTP/1.0 404 Not Found\r\n\r\n")


def wrong_answer(conn):
    conn.recv(1024)
    conn.sendall(b"hello")


def closed_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return Target("127.0.0.1", sock.getsockname()[1])


class ProbeTest(unittest.TestCase):
    def serve(self, handler):
        server = LocalServer(handler)
        self.addCleanup(server.close)
        return server.target

    def test_session_probe(self):
        self.assertTrue(make_probe("session", self.serve(echo), SESSION, 1.0).check().ok)
        result = make_probe("session", self.serve(closer), SESSION, 1.0).check()
        self.assertEqual((result.state, result.detail), ("no-reply", "closed"))
        self.assertEqual(make_probe("session", closed_port(), SESSION, 1.0).check().state, "refused")

    def test_connect_probe(self):
        self.assertTrue(make_probe("connect", self.serve(echo), SESSION, 1.0).check().ok)
        self.assertEqual(make_probe("connect", closed_port(), SESSION, 1.0).check().state, "refused")

    def test_http_probe_takes_any_status(self):
        self.assertTrue(make_probe("http", self.serve(http_ok), SESSION, 1.0).check().ok)
        self.assertFalse(make_probe("http", self.serve(echo), SESSION, 1.0).check().ok)  # echoes the request
        result = make_probe("http", self.serve(wrong_answer), SESSION, 1.0).check()
        self.assertEqual((result.state, result.detail), ("no-reply", "unexpected answer"))

    def test_rejected_setups(self):
        send_only = Session("tcp", (Message(SEND, b"x"),))
        with self.assertRaises(ValueError):
            make_probe("session", closed_port(), send_only, 1.0)
        with self.assertRaises(ValueError):
            ConnectProbe(Target("127.0.0.1", 9, "udp"), 1.0)
        with self.assertRaises(ValueError):
            make_probe("ping", closed_port(), SESSION, 1.0)


if __name__ == "__main__":
    unittest.main()
