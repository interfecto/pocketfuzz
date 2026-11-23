import tempfile
import unittest
from pathlib import Path

from pocketfuzz.session import (
    MAX_MESSAGE,
    RECV,
    SEND,
    Message,
    Session,
    SessionError,
    load_session,
    save_session,
)

GOOD = {
    "transport": "tcp",
    "messages": [{"dir": "send", "hex": "01 0000"}, {"dir": "recv", "hex": "01000568656c6c6f"}],
}


class SessionTest(unittest.TestCase):
    def test_from_json(self):
        session = Session.from_json(GOOD)
        self.assertEqual(session.transport, "tcp")
        self.assertEqual(session.messages[0], Message(SEND, b"\x01\x00\x00"))
        self.assertEqual(session.send_indices, (0,))
        self.assertTrue(session.expects_reply)

    def test_round_trip(self):
        session = Session.from_json(GOOD)
        self.assertEqual(Session.from_json(session.to_json()), session)

    def test_transport_defaults_to_tcp(self):
        self.assertEqual(Session.from_json({"messages": GOOD["messages"]}).transport, "tcp")

    def test_rejects_bad_sessions(self):
        bad = [
            [],
            {"messages": "01"},
            {"messages": [{"dir": "send"}]},
            {"messages": [{"dir": "send", "hex": "zz"}]},
            {"messages": [{"dir": "sideways", "hex": "00"}]},
            {"messages": [{"dir": "recv", "hex": "00"}]},
            {"transport": "sctp", "messages": [{"dir": "send", "hex": "00"}]},
        ]
        for obj in bad:
            with self.subTest(obj=obj), self.assertRaises(SessionError):
                Session.from_json(obj)

    def test_size_limit_is_for_udp_sends(self):
        with self.assertRaises(SessionError):
            Session("udp", (Message(SEND, bytes(MAX_MESSAGE + 1)),))
        Session("udp", (Message(SEND, b"x"), Message(RECV, bytes(MAX_MESSAGE + 1))))
        Session("tcp", (Message(SEND, bytes(MAX_MESSAGE + 1)),))

    def test_replaced(self):
        session = Session.from_json(GOOD)
        messages = session.replaced(0, b"zz")
        self.assertEqual(messages[0], Message(SEND, b"zz"))
        self.assertEqual(messages[1], session.messages[1])


class LoadSessionTest(unittest.TestCase):
    def test_save_and_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.json"
            save_session(Session.from_json(GOOD), path)
            self.assertEqual(load_session(path), Session.from_json(GOOD))

    def test_neither_json_nor_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.bin"
            path.write_bytes(b"\x00\xffnot json")
            with self.assertRaises(SessionError):
                load_session(path)

    def test_capture_needs_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "c.pcap"
            path.write_bytes(b"\xd4\xc3\xb2\xa1" + bytes(20))
            with self.assertRaises(SessionError):
                load_session(path)


if __name__ == "__main__":
    unittest.main()
