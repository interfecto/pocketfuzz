"""Deterministic mutations: one changed message per test case.

A case is derived from ``(campaign seed, case number)`` alone, so the same pair always gives the
same bytes, on any machine and any Python version. A campaign that replays a session changes one
of its messages (``make_case``); inline mode changes a packet's payload on its way to the target
and has to keep its length (``make_change``).
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TypeVar

from .session import MAX_MESSAGE, SEND, Message, Session

T = TypeVar("T")

#: Integers that sit on the edges of signed and unsigned ranges, by width in bytes.
BOUNDARY = {
    1: (0x00, 0x01, 0x7F, 0x80, 0xFF),
    2: (0x0000, 0x0001, 0x7FFF, 0x8000, 0xFFFF),
    4: (0x00000000, 0x00000001, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF),
}
ENDIANS = ("big", "little")
CHUNK = 32  # the longest run of bytes that delete, repeat and insert work on
REPEATS = (1, 2, 4, 16, 64, 256)  # extra copies of a repeated chunk
LENGTH_SCAN = 64  # length fields live in headers, so only the first bytes are searched


class Rng:
    """Random numbers fixed by this code, not by the Python version (``random.Random`` only
    promises a stable ``random()``). Each draw hashes the key and a counter with BLAKE2b."""

    def __init__(self, seed: int, case: int) -> None:
        self._key = f"{seed}:{case}:".encode()
        self._counter = 0

    def _bits64(self) -> int:
        self._counter += 1
        block = self._key + self._counter.to_bytes(8, "big")
        return int.from_bytes(hashlib.blake2b(block, digest_size=8).digest(), "big")

    def below(self, n: int) -> int:
        """A uniform integer in ``range(n)``; ``n`` must be positive."""
        limit = (1 << 64) - (1 << 64) % n
        while True:
            value = self._bits64()
            if value < limit:
                return value % n

    def choice(self, items: Sequence[T]) -> T:
        return items[self.below(len(items))]


# An operator returns the changed message, or None when it doesn't apply to this message.
Operator = Callable[[Rng, bytes, Sequence[bytes]], bytes | None]


def bit_flip(rng: Rng, data: bytes, others: Sequence[bytes]) -> bytes | None:
    if not data:
        return None
    out = bytearray(data)
    out[rng.below(len(data))] ^= 1 << rng.below(8)
    return bytes(out)


def byte_set(rng: Rng, data: bytes, others: Sequence[bytes]) -> bytes | None:
    """Sets one byte to a different value."""
    if not data:
        return None
    out = bytearray(data)
    pos = rng.below(len(data))
    out[pos] = (out[pos] + 1 + rng.below(255)) % 256
    return bytes(out)


def boundary(rng: Rng, data: bytes, others: Sequence[bytes]) -> bytes | None:
    """Overwrites a 1-, 2- or 4-byte integer with a boundary value."""
    widths = [width for width in BOUNDARY if width <= len(data)]
    if not widths:
        return None
    width = rng.choice(widths)
    pos = rng.below(len(data) - width + 1)
    value = rng.choice(BOUNDARY[width])
    return _put_int(data, pos, width, value, rng.choice(ENDIANS))


def length_field(rng: Rng, data: bytes, others: Sequence[bytes]) -> bytes | None:
    """Changes an integer that looks like a length field: its value is the number of bytes after
    it, or the length of the whole message."""
    fields = list(_length_fields(data))
    if not fields:
        return None
    pos, width, endian, value = rng.choice(fields)
    top = (1 << (8 * width)) - 1
    new = rng.choice((value + 1, value - 1, value * 2, top, 0))
    return _put_int(data, pos, width, min(new, top), endian)


def truncate(rng: Rng, data: bytes, others: Sequence[bytes]) -> bytes | None:
    if not data:
        return None
    return data[: rng.below(len(data))]


def delete_chunk(rng: Rng, data: bytes, others: Sequence[bytes]) -> bytes | None:
    if not data:
        return None
    start, length = _chunk(rng, data)
    return data[:start] + data[start + length :]


def repeat_chunk(rng: Rng, data: bytes, others: Sequence[bytes]) -> bytes | None:
    if not data:
        return None
    start, length = _chunk(rng, data)
    end = start + length
    return data[:end] + data[start:end] * rng.choice(REPEATS) + data[end:]


def insert_bytes(rng: Rng, data: bytes, others: Sequence[bytes]) -> bytes | None:
    count = 1 + rng.below(CHUNK)
    pos = rng.below(len(data) + 1)
    return data[:pos] + bytes(rng.below(256) for _ in range(count)) + data[pos:]


def splice(rng: Rng, data: bytes, others: Sequence[bytes]) -> bytes | None:
    """Joins the start of this message to the end of another message of the session."""
    donors = [other for other in others if other != data]
    if not donors:
        return None
    donor = rng.choice(donors)
    return data[: rng.below(len(data) + 1)] + donor[rng.below(len(donor) + 1) :]


#: The operators by the name saved in findings. The order is part of the case derivation.
OPERATORS: dict[str, Operator] = {
    "bitflip": bit_flip,
    "byte": byte_set,
    "boundary": boundary,
    "length": length_field,
    "truncate": truncate,
    "delete": delete_chunk,
    "repeat": repeat_chunk,
    "insert": insert_bytes,
    "splice": splice,
}
#: The operators that keep a message's length, so a changed TCP segment still fits its stream.
SAME_LENGTH = ("bitflip", "byte", "boundary", "length")


@dataclass(frozen=True)
class Case:
    """One test case: the session with message ``index`` replaced by ``data``."""

    number: int
    index: int
    operator: str
    data: bytes

    def messages(self, session: Session) -> tuple[Message, ...]:
        return session.replaced(self.index, self.data)

    def brief(self) -> dict:
        """The case without its bytes, for events."""
        return {"number": self.number, "index": self.index, "operator": self.operator}

    def to_json(self) -> dict:
        return {**self.brief(), "hex": self.data.hex()}

    @classmethod
    def from_json(cls, obj: dict) -> Case:
        return cls(obj["number"], obj["index"], obj["operator"], bytes.fromhex(obj["hex"]))


@dataclass(frozen=True)
class Change:
    """One test case of an inline run: a packet's payload as it came and as it went on."""

    number: int
    operator: str
    before: bytes
    after: bytes

    def messages(self, session: Session | None = None) -> tuple[Message, ...]:
        """What a replay sends: the changed payload alone, on a connection of its own. The
        conversation it was part of isn't kept, so a target that needs it may react differently."""
        return (Message(SEND, self.after),)

    def brief(self) -> dict:
        return {"number": self.number, "operator": self.operator}

    def to_json(self) -> dict:
        return {**self.brief(), "before": self.before.hex(), "after": self.after.hex()}

    @classmethod
    def from_json(cls, obj: dict) -> Change:
        return cls(obj["number"], obj["operator"], bytes.fromhex(obj["before"]), bytes.fromhex(obj["after"]))


def make_case(session: Session, seed: int, number: int) -> Case:
    """Derives case ``number`` of the campaign with ``seed``.

    It picks a message to send and an operator. When the operator doesn't apply, leaves the
    message unchanged, or grows a UDP message past ``MAX_MESSAGE``, the next operator in
    ``OPERATORS`` order is tried.
    """
    rng = Rng(seed, number)
    indices = session.send_indices
    index = rng.choice(indices)
    data = session.messages[index].data
    others = [session.messages[i].data for i in indices if i != index]
    limit = MAX_MESSAGE if session.transport == "udp" else None
    names = tuple(OPERATORS)
    first = rng.below(len(names))
    for name in names[first:] + names[:first]:
        out = OPERATORS[name](rng, data, others)
        if out is not None and out != data and (limit is None or len(out) <= limit):
            return Case(number, index, name, out)
    # Unreachable: bit_flip changes any non-empty message in place, insert_bytes changes an
    # empty one, and both stay within the limit.
    raise AssertionError("no operator changed the message")


def make_change(seed: int, number: int, data: bytes) -> Change:
    """Derives case ``number`` of the inline run with ``seed`` for the non-empty payload ``data``.
    When the drawn operator doesn't apply or leaves it unchanged, the next one in ``SAME_LENGTH``
    order is tried."""
    rng = Rng(seed, number)
    first = rng.below(len(SAME_LENGTH))
    for name in SAME_LENGTH[first:] + SAME_LENGTH[:first]:
        out = OPERATORS[name](rng, data, ())
        if out is not None and out != data:
            return Change(number, name, data, out)
    # Unreachable: bit_flip changes any non-empty data.
    raise AssertionError("no operator changed the data")


def _put_int(data: bytes, pos: int, width: int, value: int, endian: str) -> bytes:
    return data[:pos] + value.to_bytes(width, endian) + data[pos + width :]


def _chunk(rng: Rng, data: bytes) -> tuple[int, int]:
    """A random ``(start, length)`` inside non-empty ``data``, at most ``CHUNK`` bytes long."""
    start = rng.below(len(data))
    return start, 1 + rng.below(min(CHUNK, len(data) - start))


def _length_fields(data: bytes):
    """Yields ``(pos, width, endian, value)`` for every integer that looks like a length field."""
    size = len(data)
    for width in BOUNDARY:
        endians = ENDIANS if width > 1 else ENDIANS[:1]
        for pos in range(min(size - width + 1, LENGTH_SCAN)):
            for endian in endians:
                value = int.from_bytes(data[pos : pos + width], endian)
                if value and value in (size - pos - width, size):
                    yield pos, width, endian, value
