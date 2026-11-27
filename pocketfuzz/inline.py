"""Inline campaigns: fuzzing a target's live traffic instead of a replayed session.

The device bridges its two Ethernet ports between the target and whatever talks to it. The relay
(``pocketfuzz.relay``, started as root) changes every Nth packet on its way to the target, and the
campaign here watches the target the way a replaying one does: it probes, and a failed probe that
is confirmed becomes a finding with the last changed packets. It probes every ``probe_interval``
seconds, not after each change: a device can take a moment to fail. For the probes to reach the
target, the device takes an address of its own on the bridge.

The relay changes only what the campaign allows it: after each good probe, up to ``probe_every``
more packets, and none while a probe runs. So nothing is changed before the first probe, a target
that fails before the next probe has its trigger among the cases of its finding, and ``max_cases``
is exact. While the target is down or the campaign is paused, everything passes unchanged. The
relay ends with the campaign, also when the campaign's process dies, because its input closes.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import IO

from .campaign import MAX_CASES, PROBE_FAILED, STOPPED, Listener, Run, Settings
from .mutate import Change
from .probe import Probe
from .relay import link_address
from .session import Session
from .target import Target

ROOT = Path(__file__).resolve().parent.parent
START_WAIT = 30.0  # seconds for the relay to bridge the ports: NetworkManager and the links take a few
ANSWER_WAIT = 5.0  # seconds for the relay to answer a command
TICK = 0.2  # seconds the loop waits for an event before it looks at the clock again
LOG = "relay.log"  # what the relay wrote to its error output, in the run directory


class RelayError(RuntimeError):
    """The relay didn't start, or it ended while the campaign ran."""


def relay_command() -> list[str]:
    """How the relay is started: directly when this program is root already, else through sudo
    without a password prompt, which Flipper OS gives its user. With -B, so that root leaves no
    bytecode files in the user's copy of the repository."""
    sudo = [] if os.geteuid() == 0 else ["sudo", "-n"]
    return [*sudo, sys.executable, "-B", "-m", "pocketfuzz.relay"]


class InlineCampaign(Run):
    """A campaign on live traffic: ``ports`` are bridged, and ``address`` (``address/prefix``) is
    this device's own on the bridge. ``session`` is only what the session probe replays."""

    def __init__(
        self,
        target: Target,
        ports: Sequence[str],
        address: str,
        probe: Probe,
        out_dir: str | Path,
        settings: Settings = Settings(),
        listener: Listener | None = None,
        session: Session | None = None,
    ) -> None:
        super().__init__(target, probe, out_dir, settings, listener, session)
        self.ports = tuple(ports)
        self.address = link_address(address, target)
        # The relay's events as its reader thread takes them in; None wakes the loop.
        self._inbox: queue.Queue[dict | None] = queue.Queue()
        self._relay: subprocess.Popen[str] | None = None
        self._allowed = 0  # the changes the relay was last allowed; it starts held

    def pause(self) -> None:
        super().pause()
        self._inbox.put(None)

    def resume(self) -> None:
        super().resume()
        self._inbox.put(None)

    def stop(self) -> None:
        super().stop()
        self._inbox.put(None)

    def _start(self) -> dict:
        return {"inline": list(self.ports), "address": str(self.address), "every": self.settings.every}

    def _fuzz(self) -> str:
        settings = self.settings
        arguments = [*self.ports, str(self.target), "--hold", "--address", str(self.address)]
        arguments += ["--seed", str(settings.seed), "--every", str(settings.every)]
        arguments += ["--udp"] if self.target.transport == "udp" else []
        with open(self.out_dir / LOG, "wb") as log:
            # From the repository, so that -m finds the package under sudo too. In a session of its
            # own, so that Ctrl-C in a terminal reaches only the campaign, which ends the relay in order.
            self._relay = subprocess.Popen(
                [*relay_command(), *arguments], cwd=ROOT, text=True, start_new_session=True,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log,
            )  # fmt: skip
            threading.Thread(target=self._read, args=(self._relay.stdout,), daemon=True).start()
            try:
                reason = self._watch()
            finally:
                self._relay.stdin.close()  # ends it; it sets the network back before it exits
                code = self._relay.wait()
            if code:
                raise RelayError(f"the relay didn't set everything back: {self._last_words()}")
            return reason

    def _watch(self) -> str:
        settings = self.settings
        self._await("ready", START_WAIT)
        if not self._probe().ok:
            return PROBE_FAILED
        while True:
            if self._stop.is_set():
                return STOPPED
            # Between two probes the relay changes what it is allowed: never more than a finding
            # keeps, or than max_cases leaves. During a probe it changes nothing.
            changes = min(settings.probe_every, settings.keep)
            if settings.max_cases is not None:
                changes = min(changes, settings.max_cases - self.cases_run)
            if not self.paused:
                self._allow(changes)
            self._wait(settings.probe_interval)
            self._allow(0)  # by its answer, every change it made is counted
            if self._stop.is_set():
                return STOPPED
            reason = self._check()
            if reason or not changes:  # with no change left to make, that was the last cases' probe
                return reason or MAX_CASES

    def _wait(self, seconds: float) -> None:
        """Takes in the relay's events for ``seconds``, or until the campaign is stopped. A pause
        holds the relay at once, and a resume ends the wait, for the next probe and allowance."""
        deadline = time.monotonic() + seconds
        held = False
        while (left := deadline - time.monotonic()) > 0 and not self._stop.is_set():
            if self.paused:
                self._allow(0)
                held = True
            elif held:
                return
            if time.monotonic() - self._stats_at >= self.settings.stats_every:
                self._emit_stats()
            self._next(min(TICK, left))

    def _allow(self, changes: int) -> None:
        """Tells the relay how many more packets it may change, and waits for its answer: by
        then every change it made before is in."""
        if changes or self._allowed:
            try:
                self._relay.stdin.write(f"allow {changes}\n")
                self._relay.stdin.flush()
            except BrokenPipeError:  # it has ended; waiting for its answer says why
                pass
            self._await("allowed", ANSWER_WAIT)
            self._allowed = changes

    def _await(self, kind: str, seconds: float) -> None:
        deadline = time.monotonic() + seconds
        while (left := deadline - time.monotonic()) > 0:
            event = self._next(left)
            if event is not None and event["event"] == kind:
                return
        raise RelayError(f"the relay didn't report {kind!r} within {seconds:g} s")

    def _next(self, timeout: float) -> dict | None:
        """The relay's next event, or None when ``timeout`` seconds passed or the loop was woken.
        A change counts as a case and is kept for the next finding."""
        try:
            event = self._inbox.get(timeout=timeout)
        except queue.Empty:
            return None
        if event is None:
            return None
        if event["event"] == "changed":
            self._recent.append(Change.from_json(event))
            self.cases_run += 1
        elif event["event"] == "ended":
            raise RelayError(f"the relay ended: {self._last_words()}")
        return event

    def _last_words(self) -> str:
        """The last line the relay wrote to its error output: its error, if it had one."""
        lines = (self.out_dir / LOG).read_text(errors="replace").strip().splitlines()
        return lines[-1] if lines else "no error message"

    def _read(self, lines: IO[str]) -> None:
        """Runs in a thread of its own, so that the relay never waits to print an event."""
        try:
            with lines:
                for line in lines:
                    self._inbox.put(json.loads(line))
        finally:  # also after half a line from a relay that was killed
            self._inbox.put({"event": "ended"})
