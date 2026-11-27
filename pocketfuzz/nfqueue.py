"""The kernel's packet queue (nfnetlink_queue), spoken over a netlink socket.

An nftables rule with ``queue num N`` hands each packet it matches to the program bound to queue
N, which answers with a verdict: accept, with the packet's bytes unchanged or replaced. The
messages are those of Linux's ``include/uapi/linux/netfilter/nfnetlink_queue.h``. CPython has no
constant for the netfilter netlink family, so the numbers come from the Linux headers. Linux only;
binding a queue needs root.
"""

from __future__ import annotations

import os
import socket
import struct
from collections.abc import Iterator
from dataclasses import dataclass

NETLINK_NETFILTER = 12
SOL_NETLINK, NETLINK_NO_ENOBUFS = 270, 5
NLMSG_ERROR = 2
NLM_F_REQUEST, NLM_F_ACK = 1, 4
SUBSYS_QUEUE = 3  # nfnetlink subsystem; a message's type is subsystem << 8 | message
MSG_PACKET, MSG_VERDICT, MSG_CONFIG = 0, 1, 2
CFG_CMD, CFG_PARAMS, CFG_MASK, CFG_FLAGS = 1, 2, 4, 5
CMD_BIND = 1
COPY_PACKET = 2
FAIL_OPEN = 1  # while the queue is full, packets pass instead of being dropped
ATTR_PACKET_HDR, ATTR_VERDICT_HDR, ATTR_PAYLOAD = 1, 2, 10
ACCEPT = 1
COPY_RANGE = 0xFFFF  # the longest IP packet, so a payload is never cut short
BUFFER = 1 << 17  # one packet message: the packet plus its headers and attributes


@dataclass(frozen=True)
class Packet:
    id: int
    data: bytes  # from the IP header on


class Queue:
    """Queue ``number``, bound until :meth:`close`. Packets that come while nothing is bound pass
    unchanged when the rule says ``bypass``, and so do packets that come while the queue is full."""

    def __init__(self, number: int) -> None:
        self.number = number
        self._sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
        try:
            # Without this, a burst that overflows the socket left it congested in the lab: no packet
            # reached it any more, and all passed unchanged. With it, the ones that didn't fit pass
            # (fail-open) and the next ones arrive.
            self._sock.setsockopt(SOL_NETLINK, NETLINK_NO_ENOBUFS, 1)
            self._sock.bind((0, 0))
            self._configure(
                _attr(CFG_CMD, struct.pack("!BxH", CMD_BIND, 0))
                + _attr(CFG_PARAMS, struct.pack("!IB", COPY_RANGE, COPY_PACKET))
                + _attr(CFG_MASK, struct.pack("!I", FAIL_OPEN))
                + _attr(CFG_FLAGS, struct.pack("!I", FAIL_OPEN))
            )
        except BaseException:
            self._sock.close()
            raise

    def fileno(self) -> int:
        """The socket, for a selector: it is readable when packets wait."""
        return self._sock.fileno()

    def read(self) -> list[Packet]:
        """Waits for the next datagram and returns its packets. Each needs a verdict."""
        return self._receive()[0]

    def accept(self, packet: Packet, data: bytes | None = None) -> None:
        """Lets the packet go on, as ``data`` if given."""
        attrs = _attr(ATTR_VERDICT_HDR, struct.pack("!II", ACCEPT, packet.id))
        if data is not None:
            attrs += _attr(ATTR_PAYLOAD, data)
        self._sock.send(_message(MSG_VERDICT, self.number, attrs, NLM_F_REQUEST))

    def close(self) -> None:
        """Unbinds the queue; the kernel drops the packets still waiting for a verdict."""
        self._sock.close()

    def __enter__(self) -> Queue:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _configure(self, attrs: bytes) -> None:
        self._sock.send(_message(MSG_CONFIG, self.number, attrs, NLM_F_REQUEST | NLM_F_ACK))
        acked = False
        while not acked:
            packets, acked = self._receive()
            for packet in packets:  # queued by a rule that was there before this program
                self.accept(packet)

    def _receive(self) -> tuple[list[Packet], bool]:
        """Reads one datagram: its packets, and whether it acknowledged a config message. An
        error from the kernel raises OSError."""
        packets, acked = [], False
        for kind, body in _messages(self._sock.recv(BUFFER)):
            if kind == NLMSG_ERROR:
                code = struct.unpack_from("=i", body)[0]
                if code:
                    raise OSError(-code, os.strerror(-code))
                acked = True
            elif kind == SUBSYS_QUEUE << 8 | MSG_PACKET:
                attrs = _attrs(body[4:])  # after the nfgenmsg header
                packet_id = struct.unpack_from("!I", attrs[ATTR_PACKET_HDR])[0]
                packets.append(Packet(packet_id, attrs.get(ATTR_PAYLOAD, b"")))
        return packets, acked


def _message(kind: int, queue: int, attrs: bytes, flags: int) -> bytes:
    """A netlink message to the queue subsystem: the netlink header, then nfgenmsg (address family,
    version 0, queue number), then the attributes."""
    body = struct.pack("!BBH", socket.AF_UNSPEC, 0, queue) + attrs
    return struct.pack("=IHHII", 16 + len(body), SUBSYS_QUEUE << 8 | kind, flags, 0, 0) + body


def _attr(kind: int, data: bytes) -> bytes:
    size = 4 + len(data)
    return struct.pack("=HH", size, kind) + data + bytes(-size % 4)


def _messages(data: bytes) -> Iterator[tuple[int, bytes]]:
    """``(type, body)`` of each netlink message in one datagram."""
    offset = 0
    while offset + 16 <= len(data):
        size, kind = struct.unpack_from("=IH", data, offset)
        yield kind, data[offset + 16 : offset + size]
        offset += (size + 3) & ~3


def _attrs(data: bytes) -> dict[int, bytes]:
    attrs = {}
    offset = 0
    while offset + 4 <= len(data):
        size, kind = struct.unpack_from("=HH", data, offset)
        attrs[kind & 0x3FFF] = data[offset + 4 : offset + size]  # without the nested and byte-order flags
        offset += (size + 3) & ~3
    return attrs
