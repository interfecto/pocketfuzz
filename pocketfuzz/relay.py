"""The inline relay: the device sits between two others on its two Ethernet ports, as a bridge,
and changes the target's packets on their way through.

The kernel bridges the ports, so every other packet is forwarded at full speed. With br_netfilter,
bridged IP traffic also passes the IP forward hook, where one nftables rule hands the packets bound
for the target's address and port to a queue (``docs/inline-mode.md``, design B). The relay takes
them from there, changes the payload of every Nth with an operator that keeps its length, so TCP
sequence numbers stay right, recomputes the TCP or UDP checksum, and lets every packet go on. The
rule says ``bypass``: while nothing takes packets from the queue, they pass unchanged.

It runs as root, on Linux; ``pocketfuzz.inline`` starts it and watches the target. It prints one
JSON line per event:

- ``ready``: the bridge forwards and the queue is bound; the target and the seed;
- ``changed``: the case number, the operator, and the payload before and after;
- ``allowed``: the answer to a command, with the number it gave;
- ``stopped``: how many packets were queued and how many changed, once everything is set back.

Its input takes the command ``allow N``, one per line: from then on it changes N more packets and
passes the rest unchanged, so ``allow 0`` holds it. With ``--hold`` it starts held; without, it
changes packets from the start, any number.

It ends when its input closes, so it never outlives the program that started it, and on SIGTERM
or Ctrl-C. It then deletes the rule and the bridge, unloads br_netfilter if it loaded it, and
hands the ports back to NetworkManager if it took them from it. Whatever reads the events has to
keep up: while the relay waits to print one, the target's packets wait in the queue.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import secrets
import selectors
import shutil
import signal
import struct
import subprocess
import sys
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass

from .mutate import make_change
from .nfqueue import Queue
from .target import Target

Interface = ipaddress.IPv4Interface | ipaddress.IPv6Interface

QUEUE = 0
BRIDGE = "pf-br0"
TABLE = "pocketfuzz"
BR_NETFILTER = "/proc/sys/net/bridge"
# Where the ports taken from NetworkManager are noted, for the run after a killed one: a file per
# network namespace, as the bridge and the rule are.
TAKEN = "/run/pocketfuzz-ports-{namespace}"
FORWARDING = "3"  # a bridge port's state once it passes frames
LINK_WAIT = 10.0  # seconds for both ports to get there; a port without a link never does
TCP, UDP = 6, 17


@dataclass(frozen=True)
class Layout:
    """Where an unfragmented IPv4 or IPv6 packet's TCP or UDP header and payload start, and the
    pseudo-header its checksum covers. ``parse`` gives None for any other packet."""

    header: int
    payload: int
    protocol: int
    pseudo: bytes

    @classmethod
    def parse(cls, packet: bytes) -> Layout | None:
        version = packet[0] >> 4
        if version == 4:
            header = (packet[0] & 0x0F) * 4
            fragment = int.from_bytes(packet[6:8], "big") & 0x3FFF  # more fragments, or an offset
            if fragment or int.from_bytes(packet[2:4], "big") != len(packet):  # or a copy cut short
                return None
            protocol, length = packet[9], len(packet) - header
            pseudo = packet[12:20] + struct.pack("!xBH", protocol, length)
        elif version == 6:  # without extension headers
            header, protocol, length = 40, packet[6], len(packet) - 40
            if int.from_bytes(packet[4:6], "big") != length:
                return None
            pseudo = packet[8:40] + struct.pack("!I3xB", length, protocol)
        else:
            return None
        if protocol == TCP and length >= 20 and packet[header + 12] >> 4 >= 5:
            payload = header + (packet[header + 12] >> 4) * 4
        elif protocol == UDP and length >= 8:
            payload = header + 8
        else:
            return None
        return cls(header, payload, protocol, pseudo)

    def rewrite(self, packet: bytes, payload: bytes) -> bytes:
        """The packet with ``payload``, as long as the old one, and its checksum recomputed. A UDP
        checksum of zero over IPv4 means none, and stays zero."""
        field = self.header + (16 if self.protocol == TCP else 6)
        out = bytearray(packet)
        out[self.payload :] = payload
        if self.protocol == UDP and packet[field : field + 2] == b"\0\0":
            return bytes(out)
        out[field : field + 2] = b"\0\0"
        value = checksum(self.pseudo + out[self.header :])
        if self.protocol == UDP and value == 0:
            value = 0xFFFF  # zero would mean no checksum
        out[field : field + 2] = value.to_bytes(2, "big")
        return bytes(out)


def checksum(data: bytes) -> int:
    """The Internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


class Relay:
    """Decides what becomes of each queued packet: every ``every``-th one that carries a payload
    is changed (0 changes none), while ``allowed`` says it may; all others pass as they are."""

    def __init__(self, seed: int, every: int, allowed: int | None = None) -> None:
        self.seed, self.every = seed, every
        self.allowed = allowed  # how many more packets may be changed; None is any number
        self.packets = self.payloads = self.changed = 0

    def handle(self, packet: bytes) -> tuple[bytes | None, dict | None]:
        """The packet's new bytes (None: unchanged), and the event to report, if any."""
        self.packets += 1
        layout = Layout.parse(packet)
        if layout is None or layout.payload >= len(packet) or not self.every or self.allowed == 0:
            return None, None
        self.payloads += 1
        if self.payloads % self.every:
            return None, None
        self.changed += 1
        if self.allowed is not None:
            self.allowed -= 1
        change = make_change(self.seed, self.changed, packet[layout.payload :])
        return layout.rewrite(packet, change.after), {"event": "changed", **change.to_json()}


def link_address(text: str, target: Target) -> Interface:
    """The address this device takes on the bridge, given as ``address/prefix``. The target has
    to be in its network, so that the probes reach it through the bridge."""
    try:
        address = ipaddress.ip_interface(text)
    except ValueError:
        raise ValueError(f"{text!r}: give this device's address with its prefix, as in 10.0.0.9/24") from None
    if "%" in target.host:  # its probes would leave through the interface it names, not the bridge
        raise ValueError(f"inline mode takes no link-local target like {target.host}")
    host = ipaddress.ip_address(target.host)
    if host == address.ip or host not in address.network:
        raise ValueError(f"the target {host} has to be another address in {address.network}")
    return address


@contextmanager
def bridged(ports: Sequence[str], target: Target, address: Interface | None = None) -> Iterator[None]:
    """Bridges the two ports and queues the target's packets, and sets everything back on exit,
    each step in reverse order, even when a later one failed."""
    host = str(ipaddress.ip_address(target.host)).partition("%")[0]
    family = "ip6" if ":" in host else "ip"
    # What a killed run left behind. The names are this program's own.
    _run("nft", "delete", "table", "inet", TABLE, check=False)
    _run("ip", "link", "del", BRIDGE, check=False)
    note = TAKEN.format(namespace=os.stat("/proc/self/ns/net").st_ino)
    if os.path.exists(note):
        for port in _read(note).split():
            _run("nmcli", "device", "set", port, "managed", "yes", check=False)
        os.remove(note)
    with ExitStack() as undo:
        taken = [port for port in ports if _managed(port)]
        if taken:
            _write(note, " ".join(taken))
            undo.callback(os.remove, note)
        for port in taken:
            _run("nmcli", "device", "set", port, "managed", "no")
            undo.callback(_run, "nmcli", "device", "set", port, "managed", "yes")
        # This bridge's own switch sends its IP traffic through the IP hooks; other bridges are left alone.
        _run("ip", "link", "add", BRIDGE, "type", "bridge", f"nf_call_{family}tables", "1")
        undo.callback(_run, "ip", "link", "del", BRIDGE)
        for port in ports:
            _run("ip", "link", "set", port, "master", BRIDGE, "up")
        _run("ip", "link", "set", BRIDGE, "up")
        if address is not None:
            # Without a route to its network, which would draw this device's other traffic there,
            # and, for IPv6, without the second it takes to look for a duplicate of the address.
            flags = ["noprefixroute"] + (["nodad"] if address.version == 6 else [])
            _run("ip", "addr", "add", str(address), "dev", BRIDGE, *flags)
            # A route to the target alone, which beats any other: what this device sends it, like
            # the probes, goes out through the bridge, whatever its other networks are.
            _run("ip", "route", "add", host, "dev", BRIDGE, "src", str(address.ip))
        if not os.path.isdir(BR_NETFILTER):
            _run("modprobe", "br_netfilter")
            undo.callback(_run, "modprobe", "-r", "br_netfilter")
            for kind in ("arp", "ip", "ip6"):  # loading it turns these on for every bridge; ours has its own
                _write(f"{BR_NETFILTER}/bridge-nf-call-{kind}tables", "0")
        # Unicast only: a broadcast or multicast frame reaches more devices than the target.
        match = f"{family} daddr {host} {target.transport} dport {target.port}"
        table = (
            f"table inet {TABLE} {{\n"
            " chain forward {\n"
            "  type filter hook forward priority 0\n"
            f"  iifname {BRIDGE} meta pkttype host {match} queue flags bypass to {QUEUE}\n"
            " }\n"
            "}\n"
        )
        _run("nft", "-f", "-", stdin=table)
        undo.callback(_run, "nft", "delete", "table", "inet", TABLE)
        _await_link(ports)
        yield


def relay(
    target: Target,
    ports: Sequence[str],
    decide: Relay,
    address: Interface | None,
    emit: Callable[[dict], None],
) -> None:
    """Runs the relay until its input closes, SIGTERM or Ctrl-C."""
    signal.signal(signal.SIGTERM, signal.default_int_handler)  # ends it like Ctrl-C
    commands = sys.stdin.fileno()
    try:
        # The queue is bound first: if another program holds it, nothing has changed yet. On the way
        # out, the rule goes first, so no packet is queued while the queue closes.
        with Queue(QUEUE) as queue, bridged(ports, target, address), selectors.SelectSelector() as waiting:
            waiting.register(queue, selectors.EVENT_READ)
            waiting.register(commands, selectors.EVENT_READ)
            ready = {"target": str(target), "transport": target.transport, "seed": decide.seed}
            emit({"event": "ready", **ready})
            while True:
                for key, _ in waiting.select():
                    if key.fileobj is queue:
                        for packet in queue.read():
                            data, event = decide.handle(packet.data)
                            queue.accept(packet, data)
                            if event:
                                emit(event)
                    else:
                        lines = os.read(commands, 4096).splitlines()
                        if not lines:  # the end of the input: the program that started this is gone
                            return
                        for line in lines:
                            command, _, number = line.partition(b" ")
                            if command == b"allow" and number.isdigit():
                                decide.allowed = int(number)
                                emit({"event": "allowed", "changes": decide.allowed})
    except KeyboardInterrupt:
        pass
    finally:
        emit({"event": "stopped", "packets": decide.packets, "changed": decide.changed})


def main(argv: list[str] | None = None) -> int:
    description = "The inline relay. It runs as root."
    parser = argparse.ArgumentParser(prog="python3 -m pocketfuzz.relay", description=description)
    parser.add_argument("ports", nargs=2, metavar="port", help="the two Ethernet ports to bridge (end0 end1)")
    parser.add_argument("target", help="address:port of the device whose packets are changed")
    parser.add_argument("--udp", action="store_true", help="the target's traffic is UDP (default: TCP)")
    parser.add_argument("--seed", type=int, help="run seed (default: random)")
    parser.add_argument("--every", type=int, default=1, help="change every Nth packet with payload; 0: none")
    parser.add_argument("--address", help="this device's address on the bridge, with prefix (default: none)")
    parser.add_argument("--hold", action="store_true", help="change nothing until an allow command says so")
    args = parser.parse_args(argv)
    if args.every < 0:
        parser.error("--every must be 0 or more")
    target = Target.parse(args.target, "udp" if args.udp else "tcp")
    address = link_address(args.address, target) if args.address else None
    seed = secrets.randbits(32) if args.seed is None else args.seed
    decide = Relay(seed, args.every, allowed=0 if args.hold else None)
    relay(target, args.ports, decide, address, lambda event: print(json.dumps(event), flush=True))
    return 0


def _managed(port: str) -> bool:
    """Whether NetworkManager runs and manages the port. Only then is the port taken from it, and
    given back at the end."""
    if not shutil.which("nmcli"):
        return False
    command = ["nmcli", "-g", "GENERAL.STATE", "device", "show", port]
    shown = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    return shown.returncode == 0 and not shown.stdout.startswith("10 ")  # 10 is its state "unmanaged"


def _await_link(ports: Sequence[str]) -> None:
    """Waits until both ports forward: a frame sent before that is lost."""
    deadline = time.monotonic() + LINK_WAIT
    while waiting := [port for port in ports if _read(f"/sys/class/net/{port}/brport/state") != FORWARDING]:
        if time.monotonic() >= deadline:
            raise RuntimeError(f"no link on {' and '.join(waiting)}")
        time.sleep(0.05)


def _run(*command: str, stdin: str | None = None, check: bool = True) -> None:
    """Runs a command, apart from this program's own input and output, which carry the commands
    and the events. When it fails, what it complained about is the error, unless it may fail
    (``check=False``)."""
    source = {"stdin": subprocess.DEVNULL} if stdin is None else {"input": stdin}
    done = subprocess.run(command, **source, text=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if check and done.returncode:
        raise RuntimeError(f"{' '.join(command)}: {done.stderr.strip()}")


def _read(path: str) -> str:
    with open(path) as file:
        return file.read().strip()


def _write(path: str, value: str) -> None:
    with open(path, "w") as file:
        file.write(value)


if __name__ == "__main__":
    sys.exit(main())
