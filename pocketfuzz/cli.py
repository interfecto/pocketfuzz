"""Command line: ``python3 -m pocketfuzz run | inline | replay | show``."""

from __future__ import annotations

import argparse
import dataclasses
import math
import secrets
import signal
import sys
import time
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path

from . import __version__
from .campaign import (
    DOWN_BEFORE,
    NOT_REPRODUCED,
    PROBE_FAILED,
    REPRODUCED,
    Campaign,
    Run,
    Settings,
    new_run_dir,
    replay_finding,
)
from .finding import KINDS, load_finding
from .inline import InlineCampaign, RelayError
from .mutate import Change
from .probe import PROBES, make_probe
from .session import SessionError, load_session
from .target import Target, TargetError

WARNING = "This may crash or reset {target}. Only test devices you own or are authorized to test."
INLINE_WARNING = (
    "This changes live traffic to {target} and may crash or reset it. Only test devices you own or"
    " are authorized to test. {ports} are bridged until it ends: this device's own connections over"
    " them stop."
)
HEXDUMP_LIMIT = 256  # bytes of the changed message that ``show`` prints


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.command(args)
    except (SessionError, TargetError, RelayError, ValueError, OSError) as error:
        print(f"pocketfuzz: {error}", file=sys.stderr)
        return 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pocketfuzz", description="A network fuzzer for devices you own.")
    parser.add_argument("--version", action="version", version=f"pocketfuzz {__version__}")
    commands = parser.add_subparsers(required=True, metavar="command")

    run = commands.add_parser("run", help="fuzz a target")
    run.set_defaults(command=_run)
    run.add_argument("session", type=Path, help="session file (.json) or capture (.pcap)")
    run.add_argument("target", help="the target as address:port")
    run.add_argument("--start-case", type=_count, default=0, help="first case number (resume)")
    run.add_argument("--rate", type=_number, default=20.0, help="cases per second at most, 0 = no limit (20)")
    run.add_argument("--probe", choices=PROBES, default="session", help="health probe (session)")
    _add_watch_arguments(run)

    inline = commands.add_parser("inline", help="fuzz a target's live traffic, from between it and its peer")
    inline.set_defaults(command=_inline)
    inline.add_argument("ports", nargs=2, metavar="port", help="the two Ethernet ports to bridge (end0 end1)")
    inline.add_argument("target", help="the target as address:port")
    inline.add_argument("--address", required=True, help="this device's address on the bridge, with prefix")
    inline.add_argument("--every", type=_count, default=10,
        help="change every Nth packet with a payload; 0 changes none (10)")
    inline.add_argument("--session", type=Path, help="session for the session probe; sets the transport too")
    inline.add_argument("--udp", action="store_true", help="the traffic is UDP (default: TCP)")
    inline.add_argument("--probe", choices=PROBES, help="health probe (session with --session, else connect)")
    _add_watch_arguments(inline)

    replay = commands.add_parser("replay", help="replay a finding and check whether the target fails again")
    replay.set_defaults(command=_replay)
    replay.add_argument("finding", type=Path, help="finding directory")
    replay.add_argument("--target", help="replay to another address:port than the saved one")
    replay.add_argument("--all", action="store_true", help="replay every saved case, not only the last")
    replay.add_argument("--wait", type=_number, default=10.0, help="seconds to watch the target after (10)")
    replay.add_argument("--probe", choices=PROBES, help="health probe (default: the finding's)")
    replay.add_argument("--timeout", type=_positive, help="reply timeout (default: the finding's)")
    replay.add_argument("--down-after", type=_number,
        help="seconds of failed probes (default: the finding's)")
    replay.add_argument("--yes", action="store_true", help="skip the confirmation question")

    show = commands.add_parser("show", help="print a finding")
    show.set_defaults(command=_show)
    show.add_argument("finding", type=Path, help="finding directory")
    return parser


def _add_watch_arguments(parser: argparse.ArgumentParser) -> None:
    """What every kind of campaign takes: its seed, its limits and how it watches the target."""
    parser.add_argument("--seed", type=int, help="campaign seed (default: random)")
    parser.add_argument("--max-cases", type=_count, help="stop after this many cases")
    parser.add_argument("--max-findings", type=_count, help="stop after this many findings")
    parser.add_argument("--keep", type=_count, default=20, help="cases saved with a finding (20)")
    parser.add_argument("--out", type=Path, help="output directory (default: runs/<date-time>)")
    parser.add_argument("--timeout", type=_positive, default=1.0, help="seconds to wait for the target (1)")
    parser.add_argument("--probe-every", type=_count, default=10,
        help="cases between two probes at most (10)")
    parser.add_argument("--probe-interval", type=_positive, default=1.0,
        help="seconds between probes when down (1)")
    parser.add_argument("--down-after", type=_number, default=3.0,
        help="seconds of failed probes that count (3)")
    parser.add_argument("--recover-wait", type=_number, default=60.0,
        help="seconds to wait for a comeback (60)")
    parser.add_argument("--yes", action="store_true", help="skip the confirmation question")


def _count(text: str) -> int:
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return value


def _number(text: str) -> float:
    value = float(text)
    if not math.isfinite(value) or value < 0:
        raise argparse.ArgumentTypeError("must be a number, 0 or more")
    return value


def _positive(text: str) -> float:
    value = _number(text)
    if value == 0:
        raise argparse.ArgumentTypeError("must be more than 0")
    return value


def _run(args: argparse.Namespace) -> int:
    address = Target.parse(args.target)
    session = load_session(args.session, port=address.port)
    target = dataclasses.replace(address, transport=session.transport)
    settings = _settings(args, start_case=args.start_case, rate=args.rate)
    probe = make_probe(args.probe, target, session, args.timeout)
    if not _confirm(WARNING.format(target=target), args.yes):
        return 1
    out = args.out or new_run_dir(Path("runs"))
    campaign = Campaign(session, target, probe, out, settings, listener=_print_event)
    reason = _fuzz(campaign)
    print(f"resume with --seed {settings.seed} --start-case {campaign.next_case}")
    return 1 if reason == PROBE_FAILED else 0


def _inline(args: argparse.Namespace) -> int:
    address = Target.parse(args.target)
    session = load_session(args.session, port=address.port) if args.session else None
    if args.udp and session is not None and session.transport != "udp":
        raise ValueError(f"--udp, but the session is {session.transport}")
    transport = session.transport if session else "udp" if args.udp else "tcp"
    target = dataclasses.replace(address, transport=transport)
    settings = _settings(args, every=args.every)
    probe = make_probe(args.probe or ("session" if session else "connect"), target, session, args.timeout)
    out = args.out or new_run_dir(Path("runs"))
    campaign = InlineCampaign(target, args.ports, args.address, probe, out, settings, _print_event, session)
    if not _confirm(INLINE_WARNING.format(target=target, ports=" and ".join(args.ports)), args.yes):
        return 1
    return 1 if _fuzz(campaign) == PROBE_FAILED else 0


def _settings(args: argparse.Namespace, **more: object) -> Settings:
    return Settings(
        seed=secrets.randbits(32) if args.seed is None else args.seed,
        max_cases=args.max_cases,
        max_findings=args.max_findings,
        timeout=args.timeout,
        probe_every=args.probe_every,
        probe_interval=args.probe_interval,
        down_after=args.down_after,
        recover_wait=args.recover_wait,
        keep=args.keep,
        **more,
    )


def _fuzz(campaign: Run) -> str:
    """Runs the campaign until it ends or Ctrl-C stops it, and returns the stop reason.

    Python handles Ctrl-C in the main thread, between any two steps of it. So the handler only
    notes the Ctrl-C, and the campaign runs in a thread of its own, where this one can stop it:
    stopping it from the handler could interrupt the very lock that stopping needs."""
    interrupts = []
    previous = signal.signal(signal.SIGINT, lambda *_: interrupts.append(True))
    try:
        with ThreadPoolExecutor(max_workers=1) as thread:
            running = thread.submit(campaign.run)
            stopping = False
            while wait([running], timeout=0.2).not_done:
                if interrupts and not stopping:
                    stopping = True
                    campaign.stop()
            reason = running.result()
    finally:
        signal.signal(signal.SIGINT, previous)
    print(f"events: {campaign.out_dir / 'events.jsonl'}")
    return reason


def _replay(args: argparse.Namespace) -> int:
    finding, session = load_finding(args.finding)
    target = Target.parse(args.target, finding.target.transport) if args.target else finding.target
    cases = finding.cases if args.all else finding.cases[-1:]
    if not cases:
        raise ValueError("this finding holds no case: the target failed before a case reached it")
    timeout = finding.timeout if args.timeout is None else args.timeout
    down_after = finding.down_after if args.down_after is None else args.down_after
    probe = make_probe(args.probe or finding.probe, target, session, timeout)
    if not _confirm(WARNING.format(target=target), args.yes):
        return 1
    print(f"replaying {len(cases)} case(s) to {target}")
    verdict, result = replay_finding(finding, session, cases, target, probe, timeout, down_after, args.wait)
    if verdict == DOWN_BEFORE:
        print(f"the target fails the probe before the replay ({result.state}); is it up?")
    elif verdict == NOT_REPRODUCED:
        hint = "" if args.all else f"; --all replays all {len(finding.cases)} saved cases"
        print(f"not reproduced: the target stayed up for {args.wait:g} s{hint}")
    elif verdict == REPRODUCED:
        print(f"reproduced: {KINDS[result.state][1]}")
    else:
        seen, expected = KINDS[result.state][1], KINDS[finding.state][1]
        print(f"the target failed differently: {seen} (the finding says {expected})")
    return 0 if verdict == REPRODUCED else 1


def _show(args: argparse.Namespace) -> int:
    finding, session = load_finding(args.finding)
    found = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(finding.found_at))
    print(f"Finding {finding.number} · {finding.label}")
    print(f"Target   {finding.target} ({finding.target.transport}), seed {finding.seed}, found {found}")
    trigger = finding.trigger
    if trigger is None:
        print("No case reached the target before it failed.")
    else:
        if isinstance(trigger, Change):  # inline: a packet's payload, changed on its way
            data = trigger.after
            how = f"a packet on its way · {trigger.operator} · {len(data)} bytes"
            print(f"Case     {trigger.number:,} · {how}")
        else:
            data, sends = trigger.data, session.send_indices
            print(
                f"Case     {trigger.number:,} · message {sends.index(trigger.index) + 1} of {len(sends)}"
                f" · {trigger.operator} · {len(data)} bytes"
                f" (was {len(session.messages[trigger.index].data)})"
            )
        print(f"Saved    {len(finding.cases)} case(s) leading up to the failure")
        print()
        print(_hexdump(data[:HEXDUMP_LIMIT]))
        if len(data) > HEXDUMP_LIMIT:
            print(f"... {len(data) - HEXDUMP_LIMIT} more bytes")
    print()
    print("Probes")
    for probe in finding.probes:
        stamp = time.strftime("%H:%M:%S", time.localtime(probe["time"]))
        print(f"  {stamp}  {probe['state']} {probe['detail']}".rstrip())
    return 0


def _confirm(warning: str, yes: bool) -> bool:
    print(warning)
    if yes:
        return True
    if not sys.stdin.isatty():
        print("pocketfuzz: add --yes to confirm when not running in a terminal", file=sys.stderr)
        return False
    try:
        answer = input("Continue? [y/N] ")
    except EOFError:
        return False
    return answer.strip().lower() in ("y", "yes")


def _print_event(event: dict) -> None:
    """Prints an event as one line, at once: through a pipe too, a finding shows when it happens."""
    kind = event["event"]
    if kind == "start":
        if "inline" in event:
            changed = f"one packet in {event['every']}" if event["every"] else "no packet"
            how = f"inline between {' and '.join(event['inline'])}, {changed} changed"
        else:
            how = f"from case {event['start_case']}"
        line = f"fuzzing {event['target']} ({event['transport']}), seed {event['seed']}, {how}"
    elif kind == "stats":
        counts = f"cases {event['cases']:,}  {event['rate']}/s  findings {event['findings']}"
        line = f"{counts}  probe {event['probe']}"
    elif kind == "probe":
        line = f"probe: {event['state']} {event['detail']}".rstrip()
    elif kind == "finding":
        case = event["case"]
        where = "no case" if case is None else f"case {case['number']}, {case['operator']}"
        line = f"FINDING {event['number']}: {event['label']} ({where}) -> {event['path']}"
    elif kind == "recovered":
        line = f"finding {event['number']}: the target came back after {event['after']} s"
    else:
        found = f"{event['cases']:,} cases with {event['findings']} finding(s)"
        line = f"stopped ({event['reason']}) after {found}"
    print(line, flush=True)


def _hexdump(data: bytes) -> str:
    lines = []
    for offset in range(0, len(data), 16):
        row = data[offset : offset + 16]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"  {offset:04x}  {row.hex(' '):<47}  {text}")
    return "\n".join(lines)
