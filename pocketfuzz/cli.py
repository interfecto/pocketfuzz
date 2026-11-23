"""Command line: ``python3 -m pocketfuzz run | replay | show``."""

from __future__ import annotations

import argparse
import dataclasses
import math
import secrets
import signal
import sys
import time
from pathlib import Path

from . import __version__
from .campaign import (
    DOWN_BEFORE,
    NOT_REPRODUCED,
    PROBE_FAILED,
    REPRODUCED,
    Campaign,
    Settings,
    new_run_dir,
    replay_finding,
)
from .finding import KINDS, load_finding
from .probe import PROBES, make_probe
from .session import SessionError, load_session
from .target import Target, TargetError

WARNING = "This may crash or reset {target}. Only test devices you own or are authorized to test."
HEXDUMP_LIMIT = 256  # bytes of the changed message that ``show`` prints


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.command(args)
    except (SessionError, TargetError, ValueError, OSError) as error:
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
    run.add_argument("--seed", type=int, help="campaign seed (default: random)")
    run.add_argument("--start-case", type=_count, default=0, help="first case number (resume)")
    run.add_argument("--max-cases", type=_count, help="stop after this many cases")
    run.add_argument("--max-findings", type=_count, help="stop after this many findings")
    run.add_argument("--rate", type=_number, default=20.0, help="cases per second at most, 0 = no limit (20)")
    run.add_argument("--keep", type=_count, default=20, help="cases saved with a finding (20)")
    run.add_argument("--out", type=Path, help="output directory (default: runs/<date-time>)")
    run.add_argument("--probe", choices=PROBES, default="session", help="health probe (session)")
    run.add_argument("--timeout", type=_positive, default=1.0, help="seconds to wait for the target (1)")
    run.add_argument("--probe-every", type=_count, default=10, help="probe after this many cases (10)")
    run.add_argument("--probe-interval", type=_positive, default=1.0,
        help="seconds between probes when down (1)")
    run.add_argument("--down-after", type=_number, default=3.0,
        help="seconds of failed probes that count (3)")
    run.add_argument("--recover-wait", type=_number, default=60.0, help="seconds to wait for a comeback (60)")
    run.add_argument("--yes", action="store_true", help="skip the confirmation question")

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
    settings = Settings(
        seed=secrets.randbits(32) if args.seed is None else args.seed,
        start_case=args.start_case,
        max_cases=args.max_cases,
        max_findings=args.max_findings,
        rate=args.rate,
        timeout=args.timeout,
        probe_every=args.probe_every,
        probe_interval=args.probe_interval,
        down_after=args.down_after,
        recover_wait=args.recover_wait,
        keep=args.keep,
    )
    probe = make_probe(args.probe, target, session, args.timeout)
    if not _confirm(target, args.yes):
        return 1
    out = args.out or new_run_dir(Path("runs"))
    campaign = Campaign(session, target, probe, out, settings, listener=_print_event)
    previous = signal.signal(signal.SIGINT, lambda *_: campaign.stop())
    try:
        reason = campaign.run()
    finally:
        signal.signal(signal.SIGINT, previous)
    print(f"events: {out / 'events.jsonl'}")
    return 1 if reason == PROBE_FAILED else 0


def _replay(args: argparse.Namespace) -> int:
    finding, session = load_finding(args.finding)
    target = Target.parse(args.target, session.transport) if args.target else finding.target
    cases = finding.cases if args.all else finding.cases[-1:]
    if not cases:
        raise ValueError("this finding holds no case: the target failed before a case reached it")
    timeout = finding.timeout if args.timeout is None else args.timeout
    down_after = finding.down_after if args.down_after is None else args.down_after
    probe = make_probe(args.probe or finding.probe, target, session, timeout)
    if not _confirm(target, args.yes):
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
        sends = session.send_indices
        print(
            f"Case     {trigger.number:,} · message {sends.index(trigger.index) + 1} of {len(sends)}"
            f" · {trigger.operator} · {len(trigger.data)} bytes"
            f" (was {len(session.messages[trigger.index].data)})"
        )
        print(f"Saved    {len(finding.cases)} case(s) leading up to the failure")
        print()
        print(_hexdump(trigger.data[:HEXDUMP_LIMIT]))
        if len(trigger.data) > HEXDUMP_LIMIT:
            print(f"... {len(trigger.data) - HEXDUMP_LIMIT} more bytes")
    print()
    print("Probes")
    for probe in finding.probes:
        stamp = time.strftime("%H:%M:%S", time.localtime(probe["time"]))
        print(f"  {stamp}  {probe['state']} {probe['detail']}".rstrip())
    return 0


def _confirm(target: Target, yes: bool) -> bool:
    print(WARNING.format(target=target))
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
    kind = event["event"]
    if kind == "start":
        print(
            f"fuzzing {event['target']} ({event['transport']}), seed {event['seed']},"
            f" from case {event['start_case']}"
        )
    elif kind == "stats":
        print(
            f"cases {event['cases']:,}  {event['rate']}/s"
            f"  findings {event['findings']}  probe {event['probe']}"
        )
    elif kind == "probe":
        print(f"probe: {event['state']} {event['detail']}".rstrip())
    elif kind == "finding":
        case = event["case"]
        where = "no case" if case is None else f"case {case['number']}, {case['operator']}"
        print(f"FINDING {event['number']}: {event['label']} ({where}) -> {event['path']}")
    elif kind == "recovered":
        print(f"finding {event['number']}: the target came back after {event['after']} s")
    elif kind == "stop":
        print(
            f"stopped ({event['reason']}) after {event['cases']:,} cases with {event['findings']} finding(s);"
            f" resume with --seed {event['seed']} --start-case {event['next_case']}"
        )


def _hexdump(data: bytes) -> str:
    lines = []
    for offset in range(0, len(data), 16):
        row = data[offset : offset + 16]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"  {offset:04x}  {row.hex(' '):<47}  {text}")
    return "\n".join(lines)
