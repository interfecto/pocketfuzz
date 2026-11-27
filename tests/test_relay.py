"""The relay's packet work, without a kernel: changing payloads, checksums, and the queue's
messages. tests/test_relay_lab.py runs it for real, in network namespaces."""

import errno
import struct
import subprocess
import unittest
from unittest import mock

from pocketfuzz import nfqueue
from pocketfuzz import relay
from pocketfuzz.relay import TCP, UDP, Layout, Relay, checksum, link_address
from pocketfuzz.target import Target

SRC4, DST4 = bytes([10, 9, 0, 1]), bytes([10, 9, 0, 2])
SRC6, DST6 = bytes.fromhex("fd00" + "00" * 13 + "01"), bytes.fromhex("fd00" + "00" * 13 + "02")


def transport(protocol, payload, udp_checksum=1):
    """A TCP or UDP header and payload, with a wrong checksum (0 for UDP means none)."""
    if protocol == TCP:  # ports, sequence, ack, data offset 5 words, PSH+ACK, window, checksum, urgent
        return struct.pack("!HHIIBBHHH", 5555, 7000, 1, 1, 5 << 4, 0x18, 65535, 1, 0) + payload
    return struct.pack("!HHHH", 5555, 7000, 8 + len(payload), udp_checksum) + payload


def ipv4(protocol, payload, flags=0, udp_checksum=1):
    segment = transport(protocol, payload, udp_checksum)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 1, flags, 64, protocol, 0, SRC4, DST4)
    return header + segment


def ipv6(protocol, payload):
    segment = transport(protocol, payload)
    return struct.pack("!IHBB16s16s", 6 << 28, len(segment), protocol, 64, SRC6, DST6) + segment


def valid(packet):
    """True if the TCP or UDP checksum checks out, as the receiving kernel tests it."""
    layout = Layout.parse(packet)
    return checksum(layout.pseudo + packet[layout.header :]) == 0


class ChecksumTest(unittest.TestCase):
    def test_rfc_1071_example(self):
        self.assertEqual(checksum(bytes.fromhex("0001f203f4f5f6f7")), ~0xDDF2 & 0xFFFF)

    def test_odd_length_is_padded(self):
        self.assertEqual(checksum(b"\x01"), checksum(b"\x01\x00"))


class LayoutTest(unittest.TestCase):
    def test_rewrite_keeps_the_length_and_fixes_the_checksum(self):
        for packet in (ipv4(TCP, b"hello"), ipv4(UDP, b"hello"), ipv6(TCP, b"hello"), ipv6(UDP, b"hello")):
            with self.subTest(version=packet[0] >> 4, protocol=Layout.parse(packet).protocol):
                layout = Layout.parse(packet)
                out = layout.rewrite(packet, b"jello")
                self.assertEqual(len(out), len(packet))
                self.assertEqual(out[layout.payload :], b"jello")
                self.assertEqual(out[: layout.header], packet[: layout.header])
                self.assertTrue(valid(out))

    def test_udp_without_a_checksum_stays_without(self):
        packet = ipv4(UDP, b"hello", udp_checksum=0)
        out = Layout.parse(packet).rewrite(packet, b"jello")
        self.assertEqual(out[26:28], b"\0\0")

    def test_other_packets_are_left_alone(self):
        self.assertIsNone(Layout.parse(ipv4(1, b"ping")))  # ICMP
        self.assertIsNone(Layout.parse(ipv4(TCP, b"hello", flags=0x2000)))  # a first fragment
        self.assertIsNone(Layout.parse(ipv4(TCP, b"")[:30]))  # too short for a TCP header
        self.assertIsNone(Layout.parse(ipv4(TCP, b"hello")[:-1]))  # a copy cut short
        self.assertIsNone(Layout.parse(ipv6(UDP, b"hello")[:-1]))
        bad_offset = bytearray(ipv4(TCP, b"hello"))
        bad_offset[32] = 4 << 4  # a TCP header of 16 bytes
        self.assertIsNone(Layout.parse(bytes(bad_offset)))


class RelayTest(unittest.TestCase):
    def test_every_nth_payload_is_changed(self):
        relay = Relay(seed=1, every=2)
        payloads = [b"", b"one", b"two", b"three", b"four"]
        results = [relay.handle(ipv4(TCP, payload)) for payload in payloads]
        changed = [i for i, (data, _) in enumerate(results) if data is not None]
        self.assertEqual(changed, [2, 4])
        self.assertEqual((relay.packets, relay.payloads, relay.changed), (5, 4, 2))
        data, event = results[2]
        self.assertEqual(event["number"], 1)
        self.assertEqual(event["before"], b"two".hex())
        self.assertEqual(data[40:], bytes.fromhex(event["after"]))
        self.assertTrue(valid(data))

    def test_every_0_changes_nothing(self):
        relay = Relay(seed=1, every=0)
        self.assertEqual(relay.handle(ipv4(TCP, b"one")), (None, None))
        self.assertEqual((relay.packets, relay.changed), (1, 0))

    def test_it_changes_only_as_many_as_it_is_allowed(self):
        relay = Relay(seed=1, every=1, allowed=0)
        self.assertEqual(relay.handle(ipv4(TCP, b"one")), (None, None))
        relay.allowed = 2
        numbers = [event and event["number"] for _, event in map(relay.handle, [ipv4(TCP, b"two")] * 4)]
        self.assertEqual((numbers, relay.allowed), ([1, 2, None, None], 0))


class LinkAddressTest(unittest.TestCase):
    def test_the_target_has_to_be_another_address_in_its_network(self):
        target = Target("192.168.1.40", 554)
        self.assertEqual(str(link_address("192.168.1.250/24", target)), "192.168.1.250/24")
        for text in ("192.168.1.250", "192.168.2.250/24", "192.168.1.40/24", "fd00::5/64", "end0"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                link_address(text, target)
        self.assertEqual(str(link_address("fd00::5/64", Target("fd00::1", 80))), "fd00::5/64")
        with self.assertRaisesRegex(ValueError, "no link-local target"):
            link_address("fe80::5/64", Target("fe80::1%wlan0", 80))


class ManagedTest(unittest.TestCase):
    """A port is taken from NetworkManager only when NetworkManager manages it."""

    def managed(self, code, output):
        shown = subprocess.CompletedProcess([], code, stdout=output, stderr="")
        nmcli = mock.patch("shutil.which", return_value="/usr/bin/nmcli")
        with nmcli, mock.patch("subprocess.run", return_value=shown):
            return relay._managed("end0")

    def test_states(self):
        self.assertTrue(self.managed(0, "100 (connected)\n"))
        self.assertTrue(self.managed(0, "30 (disconnected)\n"))
        self.assertFalse(self.managed(0, "10 (unmanaged)\n"))
        self.assertFalse(self.managed(10, ""))  # it doesn't know the port
        self.assertFalse(self.managed(8, ""))  # it isn't running

    def test_without_networkmanager(self):
        with mock.patch("shutil.which", return_value=None):
            self.assertFalse(relay._managed("end0"))


class FakeSocket:
    def __init__(self, datagrams):
        self.datagrams = list(datagrams)
        self.sent = []

    def recv(self, size):
        return self.datagrams.pop(0)

    def send(self, data):
        self.sent.append(data)


def netlink(kind, body):
    return struct.pack("=IHHII", 16 + len(body), kind, 0, 0, 0) + body


def queue_with(*datagrams):
    queue = nfqueue.Queue.__new__(nfqueue.Queue)  # without binding a real socket
    queue.number = 0
    queue._sock = FakeSocket(datagrams)
    return queue


class QueueTest(unittest.TestCase):
    PACKET = nfqueue.SUBSYS_QUEUE << 8 | nfqueue.MSG_PACKET

    def test_a_packet_message_is_read(self):
        attrs = nfqueue._attr(nfqueue.ATTR_PACKET_HDR, struct.pack("!IHB", 42, 0x0800, 2)) + nfqueue._attr(
            nfqueue.ATTR_PAYLOAD, b"abcde"
        )
        queue = queue_with(netlink(self.PACKET, struct.pack("!BBH", 2, 0, 0) + attrs))
        self.assertEqual(queue.read(), [nfqueue.Packet(42, b"abcde")])

    def test_an_error_raises(self):
        queue = queue_with(netlink(nfqueue.NLMSG_ERROR, struct.pack("=i", -errno.EBUSY) + bytes(16)))
        with self.assertRaises(OSError) as raised:
            queue._receive()
        self.assertEqual(raised.exception.errno, errno.EBUSY)

    def test_a_verdict_names_the_packet_and_its_new_bytes(self):
        queue = queue_with()
        queue.accept(nfqueue.Packet(42, b"abcde"), b"abcdf")
        sent = queue._sock.sent[0]
        size, kind = struct.unpack_from("=IH", sent)
        self.assertEqual((size, kind), (len(sent), nfqueue.SUBSYS_QUEUE << 8 | nfqueue.MSG_VERDICT))
        attrs = nfqueue._attrs(sent[20:])
        self.assertEqual(attrs[nfqueue.ATTR_VERDICT_HDR], struct.pack("!II", nfqueue.ACCEPT, 42))
        self.assertEqual(attrs[nfqueue.ATTR_PAYLOAD], b"abcdf")
