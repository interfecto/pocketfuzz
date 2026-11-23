"""Sessions: the recorded conversation the fuzzer replays.

A session is the ordered list of messages between one client and the target. ``send`` messages
go from the client to the target; they are what the fuzzer changes. A ``recv`` message marks a
point where the client waits for the target's answer; its bytes are kept for reference only.

The JSON form, with payloads in hex (spaces allowed)::

    {"transport": "tcp",
     "messages": [{"dir": "send", "hex": "01 0000"},
                  {"dir": "recv", "hex": "01 0005 68656c6c6f"}]}
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .pcap import CaptureError, is_capture, read_conversation

SEND = "send"
RECV = "recv"
TRANSPORTS = ("tcp", "udp")

#: The largest UDP payload over IPv4. A UDP message is never sent or grown past this size.
MAX_MESSAGE = 65_507


class SessionError(ValueError):
    """A session can't be read, or it can't be replayed."""


@dataclass(frozen=True)
class Message:
    direction: str
    data: bytes


@dataclass(frozen=True)
class Session:
    transport: str
    messages: tuple[Message, ...]

    def __post_init__(self) -> None:
        if self.transport not in TRANSPORTS:
            raise SessionError(f"transport must be tcp or udp, not {self.transport!r}")
        for number, message in enumerate(self.messages, 1):
            if message.direction not in (SEND, RECV):
                raise SessionError(f"message {number}: direction must be send or recv")
            if self.transport == "udp" and message.direction == SEND and len(message.data) > MAX_MESSAGE:
                raise SessionError(f"message {number} is longer than a UDP datagram ({MAX_MESSAGE} bytes)")
        if not self.send_indices:
            raise SessionError("the session has no message to send")

    @property
    def send_indices(self) -> tuple[int, ...]:
        """Positions of the messages the fuzzer may change."""
        return tuple(i for i, message in enumerate(self.messages) if message.direction == SEND)

    @property
    def expects_reply(self) -> bool:
        return any(message.direction == RECV for message in self.messages)

    def replaced(self, index: int, data: bytes) -> tuple[Message, ...]:
        """The messages, with message ``index`` swapped for ``data``."""
        messages = list(self.messages)
        messages[index] = Message(SEND, data)
        return tuple(messages)

    def to_json(self) -> dict:
        return {
            "transport": self.transport,
            "messages": [{"dir": m.direction, "hex": m.data.hex()} for m in self.messages],
        }

    @classmethod
    def from_json(cls, obj: object) -> Session:
        if not isinstance(obj, dict) or not isinstance(obj.get("messages"), list):
            raise SessionError('a session is a JSON object with a "messages" list')
        messages = []
        for number, item in enumerate(obj["messages"], 1):
            try:
                messages.append(Message(item["dir"], bytes.fromhex(item["hex"])))
            except (KeyError, TypeError, ValueError):
                raise SessionError(f'message {number} needs "dir" and a "hex" payload') from None
        return cls(obj.get("transport", "tcp"), tuple(messages))


def load_session(path: str | Path, port: int | None = None) -> Session:
    """Reads a JSON session file, or the conversation with ``port`` from a pcap capture."""
    data = Path(path).read_bytes()
    if is_capture(data):
        if port is None:
            raise SessionError("reading a capture needs the target's port")
        try:
            transport, conversation = read_conversation(data, port)
        except CaptureError as error:
            raise SessionError(f"{path}: {error}") from None
        messages = tuple(Message(SEND if to_server else RECV, data) for to_server, data in conversation)
        return Session(transport, messages)
    try:
        obj = json.loads(data)
    except ValueError:  # includes undecodable bytes and invalid JSON
        raise SessionError(f"{path} is neither a session file nor a pcap capture") from None
    return Session.from_json(obj)


def save_session(session: Session, path: str | Path) -> None:
    Path(path).write_text(json.dumps(session.to_json(), indent=2) + "\n", encoding="utf-8")
