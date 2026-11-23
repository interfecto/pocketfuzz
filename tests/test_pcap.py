import struct
import tempfile
import unittest
from pathlib import Path

from pocketfuzz.pcap import CaptureError, is_capture, read_conversation
from pocketfuzz.session import RECV, SEND, Message, load_session

CLIENT = bytes([10, 0, 0, 2])
SERVER = bytes([10, 0, 0, 9])
OTHER = bytes([10, 0, 0, 3])
PORT = 554


def ipv4(src, dst, protocol, body):
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0, 64, protocol, 0, src, dst)
    return header + body


def tcp(src, dst, sport, dport, seq, payload=b"", flags=0x18):
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0)
    return ipv4(src, dst, 6, header + payload)


def udp(src, dst, sport, dport, payload):
    header = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    return ipv4(src, dst, 17, header + payload)


def ethernet(packet, vlan=False):
    tag = b"\x81\x00\x00\x07" if vlan else b""
    return b"\xaa" * 6 + b"\xbb" * 6 + tag + b"\x08\x00" + packet


def capture(frames, link_type=1, byte_order="<", magic=0xA1B2C3D4, snaplen=65535):
    """A classic pcap file; like ``tcpdump -s``, it keeps only the first ``snaplen`` bytes of a frame."""
    out = struct.pack(byte_order + "IHHiIII", magic, 2, 4, 0, 0, snaplen, link_type)
    for frame in frames:
        kept = frame[:snaplen]
        out += struct.pack(byte_order + "IIII", 0, 0, len(kept), len(frame)) + kept
    return out


def client(seq, payload):
    return tcp(CLIENT, SERVER, 40000, PORT, seq, payload)


def server(seq, payload):
    return tcp(SERVER, CLIENT, PORT, 40000, seq, payload)


class TcpTest(unittest.TestCase):
    def test_conversation(self):
        frames = [
            client(100, b""),  # handshake, no payload
            client(101, b"OPTIONS "),
            client(109, b"* RTSP/1.0\r\n\r\n"),  # joined to the previous segment
            client(101, b"OPTIONS "),  # retransmission, dropped
            tcp(OTHER, SERVER, 40001, PORT, 5, b"other client"),  # another conversation
            tcp(CLIENT, SERVER, 40000, 80, 5, b"another port"),
            server(900, b"RTSP/1.0 200 OK\r\n\r\n"),
            client(123, b"DESCRIBE"),
        ]
        transport, messages = read_conversation(capture(ethernet(f) for f in frames), PORT)
        self.assertEqual(transport, "tcp")
        self.assertEqual(
            messages,
            [(True, b"OPTIONS * RTSP/1.0\r\n\r\n"), (False, b"RTSP/1.0 200 OK\r\n\r\n"), (True, b"DESCRIBE")],
        )

    def test_partial_retransmission_keeps_new_bytes(self):
        frames = [client(1, b"abcd"), client(3, b"cdef")]
        _, messages = read_conversation(capture(ethernet(f) for f in frames), PORT)
        self.assertEqual(messages, [(True, b"abcdef")])

    def test_sequence_wraparound(self):
        frames = [client(2**32 - 2, b"ab"), client(0, b"cd"), client(2**32 - 2, b"ab")]
        _, messages = read_conversation(capture(ethernet(f) for f in frames), PORT)
        self.assertEqual(messages, [(True, b"abcd")])

    def test_out_of_order_data_is_refused(self):
        frames = [client(100, b"AB"), client(104, b"EF"), client(102, b"CD")]
        with self.assertRaisesRegex(CaptureError, "out of order"):
            read_conversation(capture(ethernet(f) for f in frames), PORT)

    def test_skips_conversations_without_client_data(self):
        frames = [
            tcp(CLIENT, SERVER, 39000, PORT, 7),  # the end of an older connection
            tcp(SERVER, CLIENT, PORT, 39000, 9, b"bye"),
            tcp(OTHER, SERVER, 41000, PORT, 1),  # a bare health check
            client(1, b"hello"),
        ]
        _, messages = read_conversation(capture(ethernet(f) for f in frames), PORT)
        self.assertEqual(messages, [(True, b"hello")])

    def test_problems_in_other_conversations_are_ignored(self):
        frames = [client(1, b"hello"), tcp(OTHER, SERVER, 41000, PORT, 1, bytes(100))]
        _, messages = read_conversation(capture((ethernet(f) for f in frames), snaplen=64), PORT)
        self.assertEqual(messages, [(True, b"hello")])

    def test_damaged_conversation_is_skipped_for_a_whole_one(self):
        frames = [client(1, b"ab"), client(9, b"gap"), tcp(OTHER, SERVER, 41000, PORT, 1, b"whole")]
        _, messages = read_conversation(capture(ethernet(f) for f in frames), PORT)
        self.assertEqual(messages, [(True, b"whole")])

    def test_data_before_the_first_segment_is_refused(self):
        frames = [client(104, b"EF"), client(100, b"ABCD")]
        with self.assertRaisesRegex(CaptureError, "out of order"):
            read_conversation(capture(ethernet(f) for f in frames), PORT)

    def test_data_missing_after_the_syn_is_refused(self):
        frames = [tcp(CLIENT, SERVER, 40000, PORT, 100, flags=0x02), client(106, b"rest")]
        with self.assertRaisesRegex(CaptureError, "missing"):
            read_conversation(capture(ethernet(f) for f in frames), PORT)

    def test_data_on_the_syn(self):
        frames = [tcp(CLIENT, SERVER, 40000, PORT, 100, b"abc", flags=0x02), client(104, b"def")]
        _, messages = read_conversation(capture(ethernet(f) for f in frames), PORT)
        self.assertEqual(messages, [(True, b"abcdef")])

    def test_offloaded_segment_with_zero_length(self):
        packet = bytearray(client(1, b"big segment"))
        packet[2:4] = b"\x00\x00"  # how a capture on the sender shows a TSO segment
        frames = [ethernet(bytes(packet))]
        _, messages = read_conversation(capture(frames), PORT)
        self.assertEqual(messages, [(True, b"big segment")])
        with self.assertRaisesRegex(CaptureError, "cut packets short"):
            read_conversation(capture(frames, snaplen=60), PORT)

    def test_conversation_seen_from_the_server_side_first(self):
        frames = [server(1, b"banner"), client(1, b"hello")]
        _, messages = read_conversation(capture(ethernet(f) for f in frames), PORT)
        self.assertEqual(messages, [(False, b"banner"), (True, b"hello")])


class FormatTest(unittest.TestCase):
    FRAMES = [client(1, b"ping"), server(1, b"pong")]
    EXPECTED = [(True, b"ping"), (False, b"pong")]

    def check(self, data):
        self.assertEqual(read_conversation(data, PORT)[1], self.EXPECTED)

    def test_big_endian_and_nanoseconds(self):
        self.check(capture((ethernet(f) for f in self.FRAMES), byte_order=">"))
        self.check(capture((ethernet(f) for f in self.FRAMES), magic=0xA1B23C4D))

    def test_vlan(self):
        self.check(capture(ethernet(f, vlan=True) for f in self.FRAMES))

    def test_ethernet_padding_is_ignored(self):
        self.check(capture(ethernet(f) + bytes(20) for f in self.FRAMES))
        frames = [ethernet(f) + bytes(20) for f in self.FRAMES]
        self.check(capture(frames, snaplen=len(frames[0]) - 10))  # the capture cut only padding

    def test_bsd_loopback(self):
        self.check(capture((b"\x02\x00\x00\x00" + f for f in self.FRAMES), link_type=0))
        self.check(capture((b"\x00\x00\x00\x02" + f for f in self.FRAMES), link_type=108))

    def test_raw_and_linux_cooked(self):
        self.check(capture(self.FRAMES, link_type=101))
        self.check(capture((bytes(14) + b"\x08\x00" + f for f in self.FRAMES), link_type=113))
        self.check(capture((b"\x08\x00" + bytes(18) + f for f in self.FRAMES), link_type=276))

    def test_both_ends_on_the_same_port(self):
        frames = [udp(CLIENT, SERVER, PORT, PORT, b"ask"), udp(SERVER, CLIENT, PORT, PORT, b"answer")]
        _, messages = read_conversation(capture(ethernet(f) for f in frames), PORT)
        self.assertEqual(messages, [(True, b"ask"), (False, b"answer")])

    def test_udp_datagrams_stay_separate(self):
        frames = [udp(CLIENT, SERVER, 5000, PORT, b"a"), udp(CLIENT, SERVER, 5000, PORT, b"b")]
        transport, messages = read_conversation(capture(ethernet(f) for f in frames), PORT)
        self.assertEqual(transport, "udp")
        self.assertEqual(messages, [(True, b"a"), (True, b"b")])


class ErrorTest(unittest.TestCase):
    def test_is_capture(self):
        self.assertTrue(is_capture(capture([])))
        self.assertTrue(is_capture(b"\x0a\x0d\x0d\x0a...."))
        self.assertFalse(is_capture(b'{"messages": []}'))

    def test_pcapng(self):
        with self.assertRaisesRegex(CaptureError, "pcapng"):
            read_conversation(b"\x0a\x0d\x0d\x0a" + bytes(40), PORT)

    def test_unknown_link_type(self):
        with self.assertRaisesRegex(CaptureError, "link type"):
            read_conversation(capture([], link_type=9999), PORT)

    def test_no_client_data(self):
        with self.assertRaisesRegex(CaptureError, "no client data"):
            read_conversation(capture([ethernet(server(1, b"banner"))]), PORT)

    def test_headers_only_capture(self):
        frames = [ethernet(client(1, bytes(100)))]
        with self.assertRaisesRegex(CaptureError, "cut packets short"):
            read_conversation(capture(frames, snaplen=54), PORT)  # no payload left

    def test_cut_packets(self):
        frames = [ethernet(client(1, bytes(100)))]
        with self.assertRaisesRegex(CaptureError, "cut packets short"):
            read_conversation(capture(frames, snaplen=80), PORT)

    def test_fragments_are_refused(self):
        first = bytearray(udp(SERVER, CLIENT, PORT, 5000, b"big answer, part 1"))
        first[6] = 0x20  # more fragments follow
        later = bytearray(udp(SERVER, CLIENT, PORT, 5000, b"part 2"))
        later[6:8] = b"\x00\x03"  # offset 24 bytes, no transport header
        frames = [udp(CLIENT, SERVER, 5000, PORT, b"ask"), bytes(first), bytes(later)]
        with self.assertRaisesRegex(CaptureError, "fragmented"):
            read_conversation(capture(ethernet(f) for f in frames), PORT)

    def test_fragments_in_other_conversations_are_ignored(self):
        fragment = bytearray(tcp(OTHER, SERVER, 41000, PORT, 1, b"frag"))
        fragment[6] = 0x20
        frames = [ethernet(bytes(fragment)), ethernet(client(1, b"ok"))]
        _, messages = read_conversation(capture(frames), PORT)
        self.assertEqual(messages, [(True, b"ok")])


class LoadSessionTest(unittest.TestCase):
    def test_load_session_reads_a_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "c.pcap"
            path.write_bytes(capture(ethernet(f) for f in FormatTest.FRAMES))
            session = load_session(path, port=PORT)
        self.assertEqual(session.transport, "tcp")
        self.assertEqual(session.messages, (Message(SEND, b"ping"), Message(RECV, b"pong")))


if __name__ == "__main__":
    unittest.main()
