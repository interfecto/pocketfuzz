"""The fuzzing loop: change one message, replay, probe, and keep what made the target fail.

``Campaign`` replays a recorded session. ``pocketfuzz.inline.InlineCampaign`` changes live traffic
instead, and shares everything else through ``Run``: the events, the probes and the findings.

A campaign writes JSON-lines events to ``<out>/events.jsonl`` and hands each one to an optional
listener:

- ``start``: target, transport, seed, probe, and the first case and number of messages (or, inline,
  the ports and how often a packet is changed);
- ``probe``: the first probe, every failed probe and the first good one after a failure;
- ``stats``: cases run, next case number, cases per second, findings, last probe state;
- ``finding``: a confirmed failure, saved under ``<out>/findings/``;
- ``recovered``: the target of a finding came back by itself;
- ``stop``: why the campaign ended, and the seed and case number to resume from.

A failed probe becomes a finding at once when the connection was refused, because only a host
that is up answers that way, and a service that restarts in a fraction of a second would
otherwise slip through. A probe that timed out or got no proper answer could be a lost packet, so
it counts only once the target has failed probes for ``down_after`` seconds.
"""

from __future__ import annotations

import json
import math
import threading
import time
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from .finding import Finding, finding_dir, save_finding
from .mutate import Case, Change, make_case
from .probe import Probe, ProbeResult
from .session import Session
from .target import OK, REFUSED, Target, replay

Listener = Callable[[dict], None]

# Stop reasons.
STOPPED = "stopped"  # stop() was called
MAX_CASES = "max-cases"
MAX_FINDINGS = "max-findings"
TARGET_DOWN = "target-down"  # the target didn't come back after a finding
PROBE_FAILED = "probe-failed"  # the probe failed before the first case
ERROR = "error"  # a local error ended the run; it is raised to the caller

# What replaying a finding showed.
REPRODUCED = "reproduced"
FAILED_DIFFERENTLY = "failed-differently"
NOT_REPRODUCED = "not-reproduced"
DOWN_BEFORE = "down-before"  # the target failed the probe before anything was replayed


@dataclass(frozen=True)
class Settings:
    seed: int = 0
    start_case: int = 0  # the first case number; resume a campaign where it stopped
    max_cases: int | None = None
    max_findings: int | None = None
    rate: float = 20.0  # cases per second at most; 0 means no limit
    timeout: float = 1.0  # seconds to wait for a connection or a reply
    # Replaying: a probe after probe_every cases even when nothing looked wrong, and every
    # probe_interval seconds while the target is down. Inline: a probe every probe_interval seconds,
    # and at most probe_every cases in between.
    probe_every: int = 10
    probe_interval: float = 1.0
    down_after: float = 3.0  # a failure counts once the target has been down this long
    recover_wait: float = 60.0  # seconds from the failure for the target to come back
    keep: int = 20  # cases saved with a finding; the trigger isn't always the last one
    stats_every: float = 5.0  # seconds between stats events
    every: int = 10  # inline mode: every Nth packet with a payload is changed; 0 changes none

    def __post_init__(self) -> None:
        limits = tuple(value for value in (self.max_cases, self.max_findings) if value is not None)
        counts = (self.seed, self.start_case, self.probe_every, self.keep, self.every, *limits)
        if not all(type(value) is int for value in counts):
            raise ValueError("seed, start case, probe-every, keep, every and the limits must be whole")
        if any(limit < 1 for limit in limits):
            raise ValueError("max-cases and max-findings must be at least 1")
        seconds = (self.timeout, self.probe_interval, self.down_after, self.recover_wait, self.stats_every)
        if not all(type(value) in (int, float) and math.isfinite(value) for value in (self.rate, *seconds)):
            raise ValueError("rates and seconds must be finite numbers")
        if min(self.rate, self.start_case, self.every) < 0:
            raise ValueError("rate, start case and every can't be negative")
        if min(self.timeout, self.probe_interval, self.stats_every) <= 0:
            raise ValueError("timeout, probe interval and stats interval must be positive")
        if self.probe_every < 1 or self.keep < 1:
            raise ValueError("probe-every and keep must be at least 1")
        if not 0 <= self.down_after <= self.recover_wait:
            raise ValueError("down-after must be between 0 and recover-wait")


class Run:
    """One fuzzing run against one target: what a campaign of either kind does with its events,
    its probes and a failed probe. A subclass brings the loop (``_fuzz``).

    ``run()`` blocks until the campaign ends. ``pause()``, ``resume()`` and ``stop()`` may be
    called from other threads. A campaign runs once.
    """

    def __init__(
        self,
        target: Target,
        probe: Probe,
        out_dir: str | Path,
        settings: Settings,
        listener: Listener | None,
        session: Session | None,
    ) -> None:
        if session is not None and session.transport != target.transport:
            raise ValueError(f"the session is {session.transport} but the target is {target.transport}")
        self.target = target
        self.probe = probe
        self.out_dir = Path(out_dir)
        self.settings = settings
        self.listener = listener
        self.session = session  # saved with each finding
        self.cases_run = 0
        self.findings = 0
        self.next_case = settings.start_case
        self._recent: deque[Case | Change] = deque(maxlen=settings.keep)
        self._stop = threading.Event()
        self._unpaused = threading.Event()
        self._unpaused.set()
        self._events: IO[str] | None = None
        self._last_probe: ProbeResult | None = None
        self._last_probe_at = 0.0
        self._stats_at = 0.0
        self._stats_cases = 0

    def pause(self) -> None:
        if not self._stop.is_set():  # a stopping campaign stays unpaused, or it would never end
            self._unpaused.clear()

    def resume(self) -> None:
        self._unpaused.set()

    def stop(self) -> None:
        """Ends the campaign after the case in flight, a paused one too."""
        self._stop.set()
        self._unpaused.set()

    @property
    def paused(self) -> bool:
        return not self._unpaused.is_set()

    def run(self) -> str:
        """Runs the campaign and returns the stop reason."""
        self.out_dir.mkdir(parents=True, exist_ok=True)
        with open(self.out_dir / "events.jsonl", "x", encoding="utf-8") as events:
            self._events = events
            self._stats_at = time.monotonic()
            self._emit(
                "start",
                target=str(self.target),
                transport=self.target.transport,
                seed=self.settings.seed,
                probe=self.probe.name,
                **self._start(),
            )
            try:
                reason = self._fuzz()
            except Exception as error:
                self._emit_stop(ERROR, error=str(error))
                raise
            self._emit_stats()
            self._emit_stop(reason)
        return reason

    def _start(self) -> dict:
        """What the start event says about this kind of campaign."""
        raise NotImplementedError

    def _fuzz(self) -> str:
        """Runs the campaign's cases and returns the stop reason."""
        raise NotImplementedError

    def _check(self) -> str | None:
        """Probes the target. Returns a stop reason, or None when fuzzing goes on."""
        result = self._probe()
        return None if result.ok else self._failed(result)

    def _failed(self, result: ProbeResult) -> str | None:
        """Saves a finding once the failed probe is confirmed, and waits for the target to come
        back. Returns a stop reason, or None when fuzzing goes on."""
        down_since = time.monotonic()
        probes = [_log_entry(result)]
        failure = self._confirm(result, down_since, probes)
        if failure is None:
            return None

        self.findings += 1
        finding = Finding(
            number=self.findings,
            state=failure.state,
            target=self.target,
            seed=self.settings.seed,
            found_at=round(time.time(), 3),
            cases=list(self._recent),
            probe=self.probe.name,
            timeout=self.settings.timeout,
            down_after=self.settings.down_after,
            probes=probes,
        )
        directory = finding_dir(self.out_dir / "findings", finding)
        save_finding(directory, finding, self.session)
        trigger = finding.trigger
        self._emit(
            "finding",
            number=finding.number,
            kind=finding.kind,
            label=finding.label,
            case=None if trigger is None else trigger.brief(),
            path=str(directory),
        )

        back_after = self._await_recovery(down_since, probes)
        finding.back_after = None if back_after is None else round(back_after, 1)
        save_finding(directory, finding, self.session)
        if back_after is None:
            return STOPPED if self._stop.is_set() else TARGET_DOWN
        self._emit("recovered", number=finding.number, after=finding.back_after)
        self._recent.clear()
        if self.settings.max_findings is not None and self.findings >= self.settings.max_findings:
            return MAX_FINDINGS
        return None

    def _confirm(self, result: ProbeResult, down_since: float, probes: list[dict]) -> ProbeResult | None:
        """Probes until the failure counts (see the module notes). Returns the failure, or None when
        the target answered again (or the campaign stopped)."""
        while not _confirmed(result, time.monotonic() - down_since, self.settings.down_after):
            if self._wait_until(down_since + self.settings.down_after):
                return None
            result = self._probe()
            probes.append(_log_entry(result))
            if result.ok:
                return None
        return result

    def _await_recovery(self, down_since: float, probes: list[dict]) -> float | None:
        """Probes until the target answers again. Returns how long it was down, or None when it
        stayed down for ``recover_wait`` seconds (or the campaign stopped)."""
        while time.monotonic() - down_since < self.settings.recover_wait:
            if self._wait_until(down_since + self.settings.recover_wait):
                return None
            result = self._probe()
            probes.append(_log_entry(result))
            if result.ok:
                return time.monotonic() - down_since
        return None

    def _wait_until(self, deadline: float) -> bool:
        """Waits one probe interval, but not past ``deadline``. True when the campaign stopped."""
        return self._stop.wait(max(0.0, min(self.settings.probe_interval, deadline - time.monotonic())))

    def _probe(self) -> ProbeResult:
        result = self.probe.check()
        previous, self._last_probe = self._last_probe, result
        self._last_probe_at = time.monotonic()
        if previous is None or not (result.ok and previous.ok):
            self._emit("probe", state=result.state, detail=result.detail)
        return result

    def _emit_stats(self) -> None:
        now = time.monotonic()
        elapsed = now - self._stats_at
        rate = (self.cases_run - self._stats_cases) / elapsed if elapsed > 0 else 0.0
        self._stats_at, self._stats_cases = now, self.cases_run
        self._emit(
            "stats",
            cases=self.cases_run,
            next_case=self.next_case,
            rate=round(rate, 1),
            findings=self.findings,
            probe=None if self._last_probe is None else self._last_probe.state,
            probe_age=round(now - self._last_probe_at, 1),
        )

    def _emit_stop(self, reason: str, **fields: object) -> None:
        counts = {"cases": self.cases_run, "findings": self.findings, "next_case": self.next_case}
        counts["seed"] = self.settings.seed  # with next_case, what resuming takes
        self._emit("stop", reason=reason, **counts, **fields)

    def _emit(self, kind: str, /, **fields: object) -> None:
        event = {"event": kind, "time": round(time.time(), 3), **fields}
        assert self._events is not None
        self._events.write(json.dumps(event) + "\n")
        self._events.flush()
        if self.listener is not None:
            self.listener(event)


class Campaign(Run):
    """A campaign that replays a recorded session with one message changed per case."""

    def __init__(
        self,
        session: Session,
        target: Target,
        probe: Probe,
        out_dir: str | Path,
        settings: Settings = Settings(),
        listener: Listener | None = None,
    ) -> None:
        super().__init__(target, probe, out_dir, settings, listener, session)
        self._last_case_at = float("-inf")

    def _start(self) -> dict:
        return {"start_case": self.settings.start_case, "messages": len(self.session.messages)}

    def _fuzz(self) -> str:
        settings = self.settings
        if not self._probe().ok:
            return PROBE_FAILED
        since_probe = 0
        while True:
            if self._stop.is_set():
                return STOPPED
            if settings.max_cases is not None and self.cases_run >= settings.max_cases:
                # The last cases still get their probe, at once: one of them may have broken the target.
                reason = self._check() if since_probe else None
                return reason or MAX_CASES
            self._pace()
            self._unpaused.wait()  # after pacing, so a pause pressed during the wait holds the next case
            if self._stop.is_set():
                return STOPPED
            case = make_case(self.session, settings.seed, self.next_case)
            self._last_case_at = time.monotonic()
            result = replay(self.target, case.messages(self.session), settings.timeout)
            self.next_case += 1
            self.cases_run += 1
            since_probe += 1
            if result.reached > case.index:  # the changed message went out
                self._recent.append(case)
            if result.status != OK or since_probe >= settings.probe_every:
                since_probe = 0
                reason = self._check()
                if reason:
                    return reason
            if time.monotonic() - self._stats_at >= settings.stats_every:
                self._emit_stats()

    def _pace(self) -> None:
        """Waits until the next case is due under the rate limit."""
        if self.settings.rate > 0:
            delay = self._last_case_at + 1 / self.settings.rate - time.monotonic()
            if delay > 0:
                self._stop.wait(delay)


def reproduce(
    session: Session,
    cases: Sequence[Case],
    target: Target,
    probe: Probe,
    timeout: float,
    down_after: float,
    wait: float,
    interval: float = 0.5,
) -> ProbeResult | None:
    """Replays ``cases`` in order, then watches the target for ``wait`` seconds. Returns the
    failure once it counts, by the same rule as a campaign, or None when the target stayed up."""
    for case in cases:
        replay(target, case.messages(session), timeout)
    deadline = time.monotonic() + wait
    down_since: float | None = None
    while True:
        result = probe.check()
        now = time.monotonic()
        if result.ok:
            down_since = None
            if now >= deadline:
                return None
        else:
            down_since = now if down_since is None else down_since
            if _confirmed(result, now - down_since, down_after):
                return result
        time.sleep(interval)


def new_run_dir(root: Path, name: str = "") -> Path:
    """A run directory under ``root`` that doesn't exist yet: the date and time, then ``name``,
    then a number when a run in the same second took the name already."""
    stamp = time.strftime("%Y%m%d-%H%M%S") + (f"-{name}" if name else "")
    path, number = root / stamp, 1
    while path.exists():
        number += 1
        path = root / f"{stamp}-{number}"
    return path


def replay_finding(
    finding: Finding,
    session: Session,
    cases: Sequence[Case],
    target: Target,
    probe: Probe,
    timeout: float,
    down_after: float,
    wait: float,
) -> tuple[str, ProbeResult | None]:
    """Checks that the target is up, replays ``cases`` and watches it (see ``reproduce``). Returns
    the verdict and the probe result behind it: the failed probe before the replay, the failure
    after it, or None when the target stayed up."""
    before = probe.check()
    if not before.ok:
        return DOWN_BEFORE, before
    failure = reproduce(session, cases, target, probe, timeout, down_after, wait)
    if failure is None:
        return NOT_REPRODUCED, None
    return (REPRODUCED if failure.state == finding.state else FAILED_DIFFERENTLY), failure


def _confirmed(result: ProbeResult, down_for: float, down_after: float) -> bool:
    """Whether a failed probe counts: a refusal at once, anything else after ``down_after``."""
    return result.state == REFUSED or down_for >= down_after


def _log_entry(result: ProbeResult) -> dict:
    return {"time": round(time.time(), 3), "state": result.state, "detail": result.detail}
