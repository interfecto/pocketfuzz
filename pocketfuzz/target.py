"""The one target of a campaign, and replaying a list of messages to it."""

from __future__ import annotations

import errno
import ipaddress
import socket
import time
from collections.abc import Sequence
from dataclasses import dataclass

from .session import MAX_MESSAGE, RECV, TRANSPORTS, Message

# Replay outcomes. Probes use the last three as their failure states.
OK = "ok"  # every message went out and every expected reply came in
CLOSED = "closed"  # the target closed the connection where a reply was expected
RESET = "reset"  # the connection was reset or broke
NO_REPLY = "no-reply"  # connected, but the target didn't answer in time
REFUSED = "refused"  # the host answered, but nothing listens on the port
UNREACHABLE = "unreachable"  # the host didn't answer at all

# ENETDOWN: a target on a direct cable takes the link down while it reboots.
_UNREACHABLE_ERRNOS = frozenset({errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EHOSTDOWN, errno.ENETDOWN})
# macOS reports a connection the peer is tearing down this way during send and recv.
_RESET_ERRNOS = frozenset({errno.ENOTCONN, errno.EPROTOTYPE})
_READ_SIZE = 65_536
# After the first bytes of a TCP answer, how long to wait for the rest of it.
_SETTLE = 0.05
_LIMITED_BROADCAST = ipaddress.IPv4Address("255.255.255.255")


class TargetError(ValueError):
    """The target can't be parsed, or it isn't a single host."""


@dataclass(frozen=True)
class Target:
    """One host and port. Only IP addresses are taken, so the target can't silently change
    through DNS. Multicast, broadcast and unspecified addresses are refused. A subnet broadcast
    address can't be recognised without the netmask, but the kernel refuses to send to one,
    because pocketfuzz never sets SO_BROADCAST."""

    host: str
    port: int
    transport: str = "tcp"

    def __post_init__(self) -> None:
        _check_host(self.host)
        if not 1 <= self.port <= 65535:
            raise TargetError(f"port {self.port} is out of range")
        if self.transport not in TRANSPORTS:
            raise TargetError(f"transport must be tcp or udp, not {self.transport!r}")

    @classmethod
    def parse(cls, text: str, transport: str = "tcp") -> Target:
        """Parses ``host:port``, with IPv6 hosts in brackets: ``[fd00::1]:80``, ``[fe80::1%eth0]:80``."""
        host, colon, port = text.rpartition(":")
        if not colon or not (port.isascii() and port.isdigit()):
            raise TargetError(f"{text!r}: give the target as address:port")
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        elif ":" in host:
            raise TargetError(f"{text!r}: write an IPv6 target as [address]:port")
        return cls(host, int(port), transport)

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"


def _check_host(host: str) -> None:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise TargetError(f"{host!r} is not an IP address") from None
    if isinstance(address, ipaddress.IPv6Address):
        if address.is_link_local and not address.scope_id:
            raise TargetError(f"{host} is link-local; add the interface, as in [{host}%eth0]:port")
        if address.ipv4_mapped:
            address = address.ipv4_mapped
    if address.is_multicast:
        raise TargetError(f"{host} is a multicast address; give a single host")
    if address.is_unspecified or address == _LIMITED_BROADCAST:
        raise TargetError(f"{host} is not a single host")


@dataclass(frozen=True)
class ReplayResult:
    status: str
    reached: int = 0  # how many messages were started: message i went out, at least in part, if i < reached
    replies: tuple[bytes, ...] = ()


def replay(target: Target, messages: Sequence[Message], timeout: float) -> ReplayResult:
    """Sends the ``send`` messages in order over a new connection. At each ``recv`` message it
    waits up to ``timeout`` seconds for the target to answer. A local error (one that says
    nothing about the target, like running out of file descriptors) is raised."""
    family = socket.AF_INET6 if ":" in target.host else socket.AF_INET
    kind = socket.SOCK_STREAM if target.transport == "tcp" else socket.SOCK_DGRAM
    # Numeric only: no DNS. The full socket address carries an IPv6 interface (scope).
    address = socket.getaddrinfo(target.host, target.port, family, kind, 0, socket.AI_NUMERICHOST)[0][4]
    with socket.socket(family, kind) as sock:
        sock.settimeout(timeout)
        if kind == socket.SOCK_STREAM:  # each message goes out at once, not held back by Nagle
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if kind == socket.SOCK_DGRAM and sock.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF) < MAX_MESSAGE:
            # macOS caps a datagram at the send buffer, 9216 bytes by default.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, MAX_MESSAGE)
        try:
            sock.connect(address)
        except OSError as error:
            return ReplayResult(_status(error, on_timeout=UNREACHABLE))
        return _exchange(sock, messages)


def _exchange(sock: socket.socket, messages: Sequence[Message]) -> ReplayResult:
    replies: list[bytes] = []
    for reached, message in enumerate(messages, 1):
        try:
            if message.direction == RECV:
                reply = _receive(sock, len(message.data))
                if not reply and sock.type == socket.SOCK_STREAM:
                    return ReplayResult(CLOSED, reached, tuple(replies))
                replies.append(reply)
            else:
                sock.sendall(message.data)
        except OSError as error:
            return ReplayResult(_status(error, on_timeout=NO_REPLY), reached, tuple(replies))
    return ReplayResult(OK, len(messages), tuple(replies))


def _receive(sock: socket.socket, size: int) -> bytes:
    """Reads one answer. A datagram is one answer. On TCP an answer can come in pieces, so after
    the first bytes this keeps reading until ``size`` bytes (the recorded answer) are in, nothing
    more comes for a moment, or the timeout has passed once more. Without that, the rest of one
    answer would be taken as the answer to the next message."""
    data = sock.recv(_READ_SIZE)
    if sock.type != socket.SOCK_STREAM or not data or len(data) >= size:
        return data
    timeout = sock.gettimeout()
    deadline = time.monotonic() + timeout
    try:
        while len(data) < size and (left := deadline - time.monotonic()) > 0:
            sock.settimeout(min(_SETTLE, left))
            more = sock.recv(_READ_SIZE)
            if not more:
                break
            data += more
    except TimeoutError:
        pass
    except OSError as error:  # what came before a reset is still the answer
        if _status(error, on_timeout=NO_REPLY) != RESET:
            raise
    finally:
        sock.settimeout(timeout)
    return data


def _status(error: OSError, on_timeout: str) -> str:
    """Maps a socket error to a replay outcome, or raises it when it is a local problem."""
    if isinstance(error, TimeoutError):
        return on_timeout
    if isinstance(error, ConnectionRefusedError):
        return REFUSED
    if isinstance(error, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return RESET
    if error.errno in _RESET_ERRNOS:
        return RESET
    if error.errno in _UNREACHABLE_ERRNOS:
        return UNREACHABLE
    raise error
