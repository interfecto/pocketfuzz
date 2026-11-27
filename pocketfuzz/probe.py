"""Health probes: is the target still doing its job?

A probe result is ``ok`` or one of three failure states, which decide what a finding is:

- ``refused``: the host answered, but nothing listens on the port (the service died);
- ``unreachable``: the host didn't answer at all (it is gone or rebooting);
- ``no-reply``: the port took the connection or datagram, but no proper answer came (a hang).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from .session import RECV, SEND, Message, Session
from .target import NO_REPLY, OK, REFUSED, UNREACHABLE, ReplayResult, Target, replay

PROBES = ("session", "connect", "http")
HTTP_REQUEST = b"GET / HTTP/1.0\r\n\r\n"
# The answer the http probe waits for; its length makes a status line split over two TCP
# segments arrive whole before it is checked.
HTTP_ANSWER = b"HTTP/1.1 200 OK\r\n"


@dataclass(frozen=True)
class ProbeResult:
    state: str
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.state == OK


class Probe(Protocol):
    name: str  # one of PROBES, so a finding can name the probe to replay it with

    def check(self) -> ProbeResult: ...


class ConnectProbe:
    """Passes when a TCP connection to the port opens."""

    name = "connect"

    def __init__(self, target: Target, timeout: float) -> None:
        if target.transport != "tcp":
            raise ValueError("the connect probe needs a TCP target")
        self.target = target
        self.timeout = timeout

    def check(self) -> ProbeResult:
        return _result(replay(self.target, (), self.timeout))


class ReplayProbe:
    """Replays fixed messages and passes when the target answers at every ``recv`` step, and the
    first answer starts with ``expect`` (if given)."""

    def __init__(
        self, name: str, target: Target, messages: Sequence[Message], timeout: float, expect: bytes = b""
    ) -> None:
        if not any(message.direction == RECV for message in messages):
            raise ValueError(f"the {name} probe needs at least one reply to wait for")
        self.name = name
        self.target = target
        self.messages = tuple(messages)
        self.timeout = timeout
        self.expect = expect

    def check(self) -> ProbeResult:
        return _result(replay(self.target, self.messages, self.timeout), self.expect)


def make_probe(kind: str, target: Target, session: Session | None, timeout: float) -> Probe:
    """Builds a probe by name: ``session`` replays the unchanged session, ``connect`` opens a TCP
    connection, ``http`` sends ``GET /`` and wants an HTTP status line back (any status)."""
    if kind == "connect":
        return ConnectProbe(target, timeout)
    if kind == "session":
        if session is None or not session.expects_reply:
            raise ValueError("the session probe needs a session with a reply; choose another probe")
        return ReplayProbe("session", target, session.messages, timeout)
    if kind == "http":
        messages = (Message(SEND, HTTP_REQUEST), Message(RECV, HTTP_ANSWER))
        return ReplayProbe("http", target, messages, timeout, expect=b"HTTP/")
    raise ValueError(f"unknown probe {kind!r}; choose one of {', '.join(PROBES)}")


def _result(replayed: ReplayResult, expect: bytes = b"") -> ProbeResult:
    """Maps a replay to a probe state. Anything after the connection opened that isn't a proper
    answer (a reset, an early close, a timeout, a wrong answer) is ``no-reply``."""
    if replayed.status in (REFUSED, UNREACHABLE):
        return ProbeResult(replayed.status)
    if replayed.status != OK:
        return ProbeResult(NO_REPLY, replayed.status)
    if expect and not (replayed.replies and replayed.replies[0].startswith(expect)):
        return ProbeResult(NO_REPLY, "unexpected answer")
    return ProbeResult(OK)
