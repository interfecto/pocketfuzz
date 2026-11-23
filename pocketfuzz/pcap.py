"""Reads one conversation out of a classic pcap capture.

Supported: classic pcap in either byte order, with microsecond or nanosecond timestamps; the link
types Ethernet (with one optional 802.1Q tag), BSD loopback, raw IPv4 and Linux cooked capture
(v1 and v2); IPv4; TCP and UDP. pcapng is not supported.

The conversation used is the first one, between one client endpoint and the port, that carries
client data and was captured whole (no gap, cut packet or fragment). So a stray end of an older
connection, a bare health check or a damaged conversation before it is skipped.

TCP is not reassembled. Segments are taken in capture order, bytes an earlier segment already
carried (retransmissions) are dropped, and back-to-back segments in the same direction are joined
into one message. A conversation where data is missing or out of order is skipped rather than read
wrong. Each UDP datagram is one message.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

_BYTE_ORDER = {
    b"\xd4\xc3\xb2\xa1": "<",  # microseconds, little-endian
    b"\x4d\x3c\xb2\xa1": "<",  # nanoseconds, little-endian
    b"\xa1\xb2\xc3\xd4": ">",  # microseconds, big-endian
    b"\xa1\xb2\x3c\x4d": ">",  # nanoseconds, big-endian
}
_PCAPNG = b"\x0a\x0d\x0d\x0a"
_FILE_HEADER = 24
_RECORD_HEADER = 16

_IPV4 = b"\x08\x00"
_VLAN = b"\x81\x00"
_TCP = 6
_UDP = 17
_SYN = 0x02  # TCP flag
_SEQ_SPACE = 1 << 32


class CaptureError(ValueError):
    """The capture can't be read, or it holds no usable conversation."""


def is_capture(data: bytes) -> bool:
    """True when ``data`` starts like a pcap or pcapng file."""
    return data[:4] in _BYTE_ORDER or data[:4] == _PCAPNG


def read_conversation(data: bytes, port: int) -> tuple[str, list[tuple[bool, bytes]]]:
    """Returns the transport and the messages of the first conversation that uses ``port``.

    The server is the side that uses ``port``. Each message is ``(to_server, payload)``.
    """
    if data[:4] == _PCAPNG:
        raise CaptureError(
            "pcapng is not supported; save the capture as pcap "
            "(for example: editcap -F pcap in.pcapng out.pcap)"
        )
    byte_order = _BYTE_ORDER.get(data[:4])
    if byte_order is None or len(data) < _FILE_HEADER:
        raise CaptureError("not a pcap capture")
    link_type = struct.unpack_from(byte_order + "I", data, 20)[0] & 0xFFFF
    unwrap = _LINK_LAYERS.get(link_type)
    if unwrap is None:
        raise CaptureError(f"link type {link_type} is not supported")

    conversations: dict[tuple, _Conversation] = {}  # in the order they first appear
    for frame, complete in _frames(data, byte_order):
        packet = unwrap(frame)
        segment = _parse_ipv4(packet, complete) if packet else None
        if segment is None or port not in (segment.src_port, segment.dst_port):
            continue
        key = _Conversation.key(segment, port)
        reverse = (key[0], key[2], key[1])
        if key not in conversations and reverse in conversations:  # both ends use the port
            key = reverse
        if key not in conversations:
            conversations[key] = _Conversation(key)
        conversations[key].add(segment)

    candidates = [c for c in conversations.values() if c.has_client_data]
    chosen = next((c for c in candidates if not c.problem), None)
    if chosen is None:  # say what is wrong with the first one that has data, or with any one
        problem = next((c.problem for c in (candidates or conversations.values()) if c.problem), None)
        raise CaptureError(problem or f"the capture holds no client data to port {port}")
    transport = "tcp" if chosen.protocol == _TCP else "udp"
    return transport, [(to_server, bytes(data)) for to_server, data in chosen.messages]


def _frames(data: bytes, byte_order: str):
    """Yields ``(frame, complete)``; a frame is incomplete when the capture kept less of it than
    was on the wire (snap length) or the file ends inside it."""
    offset = _FILE_HEADER
    while offset + _RECORD_HEADER <= len(data):
        captured, length = struct.unpack_from(byte_order + "II", data, offset + 8)
        start = offset + _RECORD_HEADER
        frame = data[start : start + captured]
        yield frame, len(frame) == length
        offset = start + captured


def _ethernet(frame: bytes) -> bytes | None:
    offset = 12
    if frame[offset : offset + 2] == _VLAN:
        offset += 4
    return frame[offset + 2 :] if frame[offset : offset + 2] == _IPV4 else None


def _bsd_loopback(frame: bytes) -> bytes | None:
    # The 4-byte address family is in the capturing host's byte order (DLT_NULL) or big-endian
    # (DLT_LOOP); AF_INET is 2 on every BSD and on macOS.
    return frame[4:] if frame[:4] in (b"\x02\x00\x00\x00", b"\x00\x00\x00\x02") else None


def _raw(frame: bytes) -> bytes | None:
    return frame if frame[:1] and frame[0] >> 4 == 4 else None


def _linux_cooked(frame: bytes) -> bytes | None:
    return frame[16:] if frame[14:16] == _IPV4 else None


def _linux_cooked_v2(frame: bytes) -> bytes | None:
    return frame[20:] if frame[0:2] == _IPV4 else None


_LINK_LAYERS = {
    0: _bsd_loopback,
    1: _ethernet,
    101: _raw,
    108: _bsd_loopback,
    113: _linux_cooked,
    228: _raw,
    276: _linux_cooked_v2,
}


@dataclass(frozen=True)
class _Segment:
    protocol: int
    src: bytes
    dst: bytes
    src_port: int
    dst_port: int
    seq: int  # TCP sequence number of the first payload byte; 0 for UDP
    payload: bytes
    complete: bool  # False when the capture cut the packet short
    syn: bool = False  # a TCP SYN: the stream's data starts at seq
    fragment: bool = False  # the first fragment of a bigger IP packet


def _parse_ipv4(packet: bytes, complete: bool) -> _Segment | None:
    """The TCP or UDP segment in an IPv4 packet, or None for anything else (including the later
    fragments of a packet, which carry no ports). ``complete`` says whether the capture kept the
    whole frame."""
    if len(packet) < 20 or packet[0] >> 4 != 4 or packet[9] not in (_TCP, _UDP):
        return None
    fragment_field = int.from_bytes(packet[6:8], "big")
    if fragment_field & 0x1FFF:  # a later fragment
        return None
    protocol = packet[9]
    header = (packet[0] & 0x0F) * 4
    declared = int.from_bytes(packet[2:4], "big")
    # A length of 0 is what a capture on the sending host shows for an offloaded (TSO) segment.
    total = declared or len(packet)
    # A frame the capture cut only in its Ethernet padding still holds the whole packet.
    complete = complete or 0 < declared <= len(packet)
    if header < 20:
        return None
    body = packet[header:total]
    if len(body) < (20 if protocol == _TCP else 8):
        return None
    src_port, dst_port = struct.unpack_from("!HH", body)
    if protocol == _TCP:
        syn = bool(body[13] & _SYN)
        # A SYN takes one sequence number before its data (TCP Fast Open sends data with it).
        seq = (int.from_bytes(body[4:8], "big") + syn) % _SEQ_SPACE
        payload = body[(body[12] >> 4) * 4 :]
    else:
        syn, seq, payload = False, 0, body[8:]
    fragment = bool(fragment_field & 0x2000)  # more fragments follow
    return _Segment(
        protocol, packet[12:16], packet[16:20], src_port, dst_port, seq, payload, complete, syn, fragment
    )


class _Conversation:
    """The messages between one client endpoint and the server port."""

    def __init__(self, key: tuple) -> None:
        self.protocol, self.client, self.server = key
        self.messages: list[tuple[bool, bytearray]] = []
        self.problem: str | None = None  # why the messages can't be trusted
        self._first_seq: dict[bool, int] = {}  # per direction, the stream read so far is
        self._next_seq: dict[bool, int] = {}  # first_seq up to (not including) next_seq

    @staticmethod
    def key(segment: _Segment, port: int) -> tuple:
        """``(protocol, client, server)``; the server is the end that uses ``port``."""
        src, dst = (segment.src, segment.src_port), (segment.dst, segment.dst_port)
        return (segment.protocol, src, dst) if segment.dst_port == port else (segment.protocol, dst, src)

    @property
    def has_client_data(self) -> bool:
        return any(to_server for to_server, _ in self.messages)

    def add(self, segment: _Segment) -> None:
        to_server = (segment.dst, segment.dst_port) == self.server
        if segment.fragment:
            self.problem = "the capture holds fragmented IP packets, which aren't supported"
            return
        if not segment.complete:
            self.problem = "the capture cut packets short; capture whole packets (tcpdump -s 0)"
        if self.protocol == _UDP:
            self.messages.append((to_server, bytearray(segment.payload)))
            return
        payload = self._unseen(to_server, segment)
        if not payload:
            return
        if self.messages and self.messages[-1][0] == to_server:
            self.messages[-1][1].extend(payload)
        else:
            self.messages.append((to_server, bytearray(payload)))

    def _unseen(self, to_server: bool, segment: _Segment) -> bytes:
        """Drops the bytes of a TCP segment that an earlier segment already carried."""
        seq, payload = segment.seq, segment.payload
        if segment.syn and to_server not in self._first_seq:  # the stream's data starts right here
            self._first_seq[to_server] = self._next_seq[to_server] = seq
        if not payload:
            return payload
        if to_server not in self._first_seq:
            self._first_seq[to_server] = seq
        else:
            first, expected = self._first_seq[to_server], self._next_seq[to_server]
            start = (seq - first) % _SEQ_SPACE  # where the segment begins in the stream read so far
            have = (expected - first) % _SEQ_SPACE
            if start >= _SEQ_SPACE // 2 or start > have:  # bytes before the stream, or after a gap
                self.problem = (
                    "TCP data is missing from the capture or out of order; capture on the client or "
                    "the target itself"
                )
            else:
                payload = payload[have - start :]
                seq = expected
        if payload:
            self._next_seq[to_server] = (seq + len(payload)) % _SEQ_SPACE
        return payload
