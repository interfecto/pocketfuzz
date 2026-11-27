#!/usr/bin/env python3
# /// flipctl
# name = "Fuzzer"
# status = true
# ///
"""Fuzzer, on the panel: tests a device you own with slightly broken versions of its traffic.

The fuzzing is the pocketfuzz engine's, and this file only starts it and shows what it reports. A
script app is one file, so the engine sits apart from it, in a copy of the pocketfuzz repository
at ~/pocketfuzz ($POCKETFUZZ_HOME puts it elsewhere). Two folders there hold what the app works
with: `campaigns`, the plans the owner writes (a session, a target and settings, see
pocketfuzz/plan.py), and `runs`, where each campaign keeps its events and findings. Nobody types an
address here: a campaign's target is the one its plan names, and nothing is sent before a Yes on
the warning.

A plan marked inline changes the target's live traffic instead: the engine bridges the two
Ethernet ports between the target and whatever talks to it, through its relay, which it starts as
root (pocketfuzz/inline.py).

A campaign runs in a thread that reports through a queue the panel's loop reads, so Back, which
sends the app to the background, leaves it running for as long as it takes.

OK opens a plan or a finding. On a running campaign, the first soft key stops it, Findings lists
what it found, and the last soft key pauses it. On a finding, the last soft key replays it.
"""

import asyncio
import os
import queue
import sys
import threading
import time
from pathlib import Path

import flipctl

HOME = Path(os.environ.get("POCKETFUZZ_HOME", Path.home() / "pocketfuzz"))
sys.path.insert(0, str(HOME))

try:
    from pocketfuzz.campaign import (
        DOWN_BEFORE,
        ERROR,
        FAILED_DIFFERENTLY,
        NOT_REPRODUCED,
        REPRODUCED,
        Campaign,
        new_run_dir,
        replay_finding,
    )
    from pocketfuzz.finding import load_finding
    from pocketfuzz.inline import InlineCampaign
    from pocketfuzz.plan import load_plans
    from pocketfuzz.probe import make_probe
except ImportError as error:
    ENGINE_MISSING = f"The pocketfuzz engine was not found in {HOME}: {error}"
else:
    ENGINE_MISSING = ""

STATS_EVERY = 1.0  # seconds between the engine's stats events, so the screen keeps up
REPLAY_WAIT = 10.0  # seconds a replayed finding's target is watched
SHORT = {"service-died": "Service Died", "host-gone": "Host Gone", "hang": "Hang"}

# Detail draws a text row in Busy9px, which is wider than the face flipctl.wrap() measures with,
# so flipctl.wrap() lines can run past the edge. These are Busy9px's advance widths for ASCII
# 32..126, from flipctl-slint's crates/flipper-ui/src/font/row.rs.
ROW_ADVANCES = (
    6, 3, 4, 9, 8, 10, 9, 2, 4, 4, 6, 6, 3, 4, 2, 6,  # space to /
    7, 5, 7, 7, 7, 7, 7, 7, 7, 7, 2, 3, 5, 6, 5, 6,  # 0 to ?
    10, 8, 7, 7, 8, 7, 7, 8, 8, 4, 7, 7, 7, 10, 8, 8,  # @ to O
    7, 8, 7, 7, 8, 8, 8, 10, 8, 8, 7, 3, 6, 3, 6, 6,  # P to _
    4, 6, 6, 6, 6, 6, 5, 6, 6, 4, 4, 6, 4, 8, 6, 6,  # ` to o
    6, 6, 5, 6, 5, 6, 6, 10, 6, 6, 6, 4, 2, 4, 8,  # p to ~
)


def advance(char: str) -> int:
    """Pixels from one glyph to the next in a Detail text row. Other characters draw as `?`."""
    return ROW_ADVANCES[ord(char if " " <= char <= "~" else "?") - 32]


def row_width(text: str) -> int:
    """Pixels `text` takes in a Detail text row, measured as flipctl measures its fonts: the
    advances less the spacing column after the last glyph."""
    return max(0, sum(map(advance, text)) - 1)


def wrap(text: str) -> list:
    """`text` as lines for Detail text rows, broken at spaces. A word wider than a row is split,
    so the end of a long path or error stays on screen."""
    width = flipctl.theme("panel_w", 256) - 2 * flipctl.theme("margin_h", 8)
    lines, line = [], ""
    for word in text.split():
        joined = f"{line} {word}" if line else word
        if row_width(joined) <= width:
            line = joined
            continue
        if line:
            lines.append(line)
        while row_width(word) > width:
            cut, used = 1, advance(word[0]) - 1  # as many glyphs as fit, at least one
            while used + advance(word[cut]) <= width:
                used += advance(word[cut])
                cut += 1
            lines.append(word[:cut])
            word = word[cut:]
        line = word
    if line:
        lines.append(line)
    return lines or [""]


class Fuzzer:
    """A campaign, or the replay of one of its findings, and what the screens show of them.

    One piece of work runs at a time, in a thread that only puts events on a queue. `take` applies
    them on the panel's loop, so the state here is only ever changed from that one thread.
    """

    def __init__(self, home: Path):
        self.home = home
        self.plans, self.errors = load_plans(home / "campaigns")
        self.thread = None
        self.events = queue.Queue()
        self.plan = None
        self.campaign = None
        self._clear()

    def _clear(self) -> None:
        self.started = self.ended = time.monotonic()
        self.cases = 0
        self.rate = 0.0
        self.probe = "-"
        self.probe_at = None  # wall-clock time of the probe shown
        self.findings = []  # finding events, with "after" once the target came back
        self.stopping = False
        self.stopped = None  # the stop reason, once the campaign reported its end
        self.error = ""  # why the campaign ended with an error
        self.replays = {}  # finding number -> what its last replay showed
        self.replay_errors = {}  # finding number -> why its last replay ended with an error

    @property
    def busy(self) -> bool:
        return self.thread is not None and self.thread.is_alive()

    @property
    def live(self) -> bool:
        """A campaign is on and hasn't reported its end yet."""
        return self.campaign is not None and self.stopped is None

    def start(self, plan) -> None:
        if self.busy:
            return
        settings = plan.make_settings(stats_every=STATS_EVERY)
        probe = make_probe(plan.probe, plan.target, plan.session, settings.timeout)
        out = new_run_dir(self.home / "runs", plan.path.stem)
        self._clear()
        events = self.events = queue.Queue()  # what an earlier campaign left unread is not this one's
        self.plan = plan
        if plan.inline:
            campaign = InlineCampaign(
                plan.target, plan.ports, plan.inline, probe, out, settings, events.put, plan.session
            )
        else:
            campaign = Campaign(plan.session, plan.target, probe, out, settings, events.put)
        self.campaign = campaign

        def work() -> None:
            try:
                campaign.run()
            except Exception as error:  # it reported this with its stop event, unless it never started
                events.put({"event": "failed", "error": str(error)})
                raise

        self._spawn(work)

    def pause_or_resume(self) -> None:
        if self.live and not self.stopping:
            self.campaign.resume() if self.campaign.paused else self.campaign.pause()

    def stop(self) -> None:
        if self.live:
            self.campaign.stop()
            self.stopping = True

    def can_replay(self, number: int) -> bool:
        """An inline finding isn't replayed here: its packets were part of a live conversation,
        and the bridge they crossed is gone when the campaign has ended."""
        finding = self.finding(number)
        return not (self.busy or self.plan.inline) and finding is not None and finding["case"] is not None

    def replay(self, number: int) -> None:
        """Sends a finding's newest case again to the campaign's target, which the warning named,
        with the probe settings the finding was found with, and keeps the verdict."""
        if not self.can_replay(number):
            return
        self.replays[number] = "replaying"
        self.replay_errors.pop(number, None)
        path, target, events = self.finding(number)["path"], self.plan.target, self.events

        def work() -> None:
            try:
                finding, session = load_finding(path)
                probe = make_probe(finding.probe, target, session, finding.timeout)
                verdict, _ = replay_finding(
                    finding, session, finding.cases[-1:], target, probe,
                    finding.timeout, finding.down_after, REPLAY_WAIT,
                )
            except Exception as error:
                events.put({"event": "replayed", "number": number, "error": str(error)})
                raise
            events.put({"event": "replayed", "number": number, "verdict": verdict})

        self._spawn(work)

    def _spawn(self, work) -> None:
        self.thread = threading.Thread(target=work, daemon=True)
        self.thread.start()

    def finding(self, number: int):
        return next((f for f in self.findings if f["number"] == number), None)

    def take(self) -> bool:
        """Applies the events that came in since the last look. True if there were any."""
        changed = False
        while True:
            try:
                event = self.events.get_nowait()
            except queue.Empty:
                return changed
            changed = True
            self._apply(event)

    def _apply(self, event: dict) -> None:
        kind = event["event"]
        if kind == "stats":
            self.cases, self.rate = event["cases"], event["rate"]
            if event["probe"] is not None:
                self.probe, self.probe_at = event["probe"], event["time"] - event["probe_age"]
        elif kind == "probe":
            self.probe, self.probe_at = event["state"], event["time"]
        elif kind == "finding":
            self.findings.append(dict(event))
        elif kind == "recovered":
            self.finding(event["number"])["after"] = event["after"]
        elif kind == "stop":
            self.cases, self.stopped, self.ended = event["cases"], event["reason"], time.monotonic()
            self.error = event.get("error", "")
        elif kind == "replayed" and "error" in event:
            self.replays[event["number"]] = "error"
            self.replay_errors[event["number"]] = event["error"]
        elif kind == "replayed":
            self.replays[event["number"]] = {
                REPRODUCED: "reproduced",
                FAILED_DIFFERENTLY: "failed differently",
                NOT_REPRODUCED: "not reproduced",
                DOWN_BEFORE: "target down already",
            }[event["verdict"]]
        elif kind == "failed" and self.stopped is None:
            self.stopped, self.ended, self.error = ERROR, time.monotonic(), event["error"]

    def state(self) -> str:
        if self.stopped is not None:
            return self.stopped.replace("-", " ")
        if self.campaign.paused:
            return "paused"
        return "stopping" if self.stopping else "running"

    def elapsed(self) -> str:
        seconds = int((time.monotonic() if self.live else self.ended) - self.started)
        return f"{seconds // 3600:02d}:{seconds // 60 % 60:02d}:{seconds % 60:02d}"

    def probe_text(self) -> str:
        if self.probe_at is None:
            return self.probe
        return f"{self.probe}, {max(0, int(time.time() - self.probe_at))} s ago"


class Screens:
    """The five views and what each key does on them."""

    def __init__(self, fuzzer: Fuzzer):
        self.fuzzer = fuzzer
        self.warned = None  # (target, what Yes does, the view No goes back to)
        self.number = None  # the finding on show
        self.plans = flipctl.Menu(items=self.plan_items, buttons=["Close"])
        self.warning = flipctl.Detail(rows=self.warning_rows, buttons=["No", "", "", "", "Yes"])
        self.status = flipctl.Detail(rows=self.status_rows, buttons=self.status_buttons)
        self.findings = flipctl.Menu(items=self.finding_items, buttons=["Back"])
        self.detail = flipctl.Detail(rows=self.detail_rows, buttons=self.detail_buttons)
        self.plans.on_key(self.plans_key)
        self.warning.on_key(self.warning_key)
        self.status.on_key(self.status_key)
        self.findings.on_key(self.findings_key)
        self.detail.on_key(self.detail_key)

    def redraw(self) -> None:
        for view in (self.plans, self.warning, self.status, self.findings, self.detail):
            view.redraw()  # only the view on show draws

    # Plans: the campaign of this session first, then the plans while nothing runs. A running
    # campaign is left only through Back (to the background) or its Stop, so Close here never
    # cuts one short.

    def plan_entries(self) -> list:
        entries = [None] if self.fuzzer.campaign is not None else []  # None is the campaign
        return entries if self.fuzzer.busy else entries + self.fuzzer.plans

    def plan_items(self) -> list:
        fuzzer = self.fuzzer
        items = []
        for plan in self.plan_entries():
            if plan is None:
                items.append(flipctl.item(fuzzer.plan.name, status=fuzzer.state(), tag="now"))
            else:
                status = f"{plan.target.port}/{plan.target.transport}" + (" inline" if plan.inline else "")
                items.append(flipctl.item(plan.name, status=status))
        if not items:
            items.append(flipctl.item("No plans in campaigns/", dim=True))
        return items + [flipctl.item(error, dim=True) for error in fuzzer.errors]

    def plans_key(self, key) -> bool:
        if key is not flipctl.Key.OK:
            return False
        entries = self.plan_entries()
        if self.plans.selected < len(entries):
            plan = entries[self.plans.selected]
            if plan is None:
                self.status.show()
            else:

                def start() -> None:
                    self.fuzzer.start(plan)
                    self.status.show()

                self.warn(plan.target, start, back=self.plans, ports=plan.ports if plan.inline else ())
        return True

    # Warning: before anything is sent.

    def warn(self, target, then, back, ports=()) -> None:
        """Asks before anything is sent to ``target``. ``ports`` are the ones an inline campaign bridges."""
        self.warned = (target, then, back, ports)
        self.warning.show()

    def warning_rows(self) -> list:
        target, _, _, ports = self.warned
        if ports:
            text = (
                f"This changes live traffic to {target} and may crash or reset it. Only test devices"
                f" you own or are authorized to test. {' and '.join(ports)} are bridged until it ends."
            )
        else:
            text = f"This may crash or reset {target}. Only test devices you own or are authorized to test."
        return [flipctl.text(line) for line in wrap(text)]

    def warning_key(self, key) -> bool:
        _, then, back, _ = self.warned
        if key is flipctl.Key.RUN:
            then()
        elif key is flipctl.Key.ESCAPE:
            back.show()
        else:
            return False
        return True

    # Status: the campaign as it runs.

    def status_rows(self) -> list:
        fuzzer = self.fuzzer
        rows = [
            flipctl.heading(fuzzer.plan.name, fuzzer.elapsed()),
            flipctl.pair("Cases", f"{fuzzer.cases:,} ({fuzzer.rate:g}/s)"),
            flipctl.pair("Probe", fuzzer.probe_text()),
            flipctl.pair("Findings", str(len(fuzzer.findings))),
            flipctl.pair("Target", str(fuzzer.plan.target), dim=True),
            flipctl.pair("State", fuzzer.state()),
        ]
        if fuzzer.error:
            rows += [flipctl.text(line, dim=True) for line in wrap(fuzzer.error)]
        return rows

    def status_buttons(self) -> list:
        fuzzer = self.fuzzer
        if not fuzzer.live:
            return ["Back", "", "", "Findings", ""]
        if fuzzer.stopping:
            return ["Stop", "", "", "Findings", ""]
        return ["Stop", "", "", "Findings", "Resume" if fuzzer.campaign.paused else "Pause"]

    def status_key(self, key) -> bool:
        fuzzer = self.fuzzer
        if key is flipctl.Key.ESCAPE:
            fuzzer.stop() if fuzzer.live else self.plans.show()
        elif key is flipctl.Key.RUN:
            fuzzer.pause_or_resume()
        elif key is flipctl.Key.EDIT:
            self.findings.show()
        else:
            return False
        return True

    # Findings: the list, then one finding.

    def finding_items(self) -> list:
        items = []
        for finding in self.fuzzer.findings:
            back = f"back {finding['after']:g} s" if finding.get("after") is not None else ""
            items.append(flipctl.item(f"{finding['number']} {SHORT[finding['kind']]}", status=back))
        return items or [flipctl.item("No findings yet", dim=True)]

    def findings_key(self, key) -> bool:
        if key is flipctl.Key.ESCAPE:
            self.status.show()
        elif key is flipctl.Key.OK:
            if self.fuzzer.findings:
                self.number = self.fuzzer.findings[self.findings.selected]["number"]
                self.detail.show()
        else:
            return False
        return True

    def detail_rows(self) -> list:
        fuzzer = self.fuzzer
        finding = fuzzer.finding(self.number)
        case = finding["case"]
        rows = [flipctl.heading(f"Finding {finding['number']}", SHORT[finding["kind"]])]
        if case is None:
            rows.append(flipctl.text("No case reached the target first", dim=True))
        else:
            rows.append(flipctl.pair("Case", f"{case['number']:,}"))
            if "index" in case:  # a replayed session's message; an inline case is a packet on its way
                sends = fuzzer.plan.session.send_indices
                rows.append(flipctl.pair("Message", f"{sends.index(case['index']) + 1} of {len(sends)}"))
            rows.append(flipctl.pair("Change", case["operator"]))
        after = finding.get("after")
        rows.append(flipctl.pair("Back After", "-" if after is None else f"{after:g} s"))
        rows.append(flipctl.pair("Replay", fuzzer.replays.get(finding["number"], "-")))
        error = fuzzer.replay_errors.get(finding["number"])
        if error:
            rows += [flipctl.text(line, dim=True) for line in wrap(error)]
        return rows

    def detail_buttons(self) -> list:
        return ["Back", "", "", "", "Replay" if self.fuzzer.can_replay(self.number) else ""]

    def detail_key(self, key) -> bool:
        if key is flipctl.Key.ESCAPE:
            self.findings.show()
        elif key is flipctl.Key.RUN:
            number = self.number
            if self.fuzzer.can_replay(number):

                def replay() -> None:
                    self.fuzzer.replay(number)
                    self.detail.show()

                self.warn(self.fuzzer.plan.target, replay, back=self.detail)
        else:
            return False
        return True


async def tick(screens: Screens) -> None:
    """Engine events as they arrive, and the clock once a second."""
    count = 0
    while True:
        await asyncio.sleep(0.25)
        count += 1
        if screens.fuzzer.take() or count % 4 == 0:
            screens.redraw()


def main() -> None:
    if ENGINE_MISSING:
        lines = wrap(ENGINE_MISSING)
        flipctl.Detail(rows=lambda: [flipctl.text(line) for line in lines], buttons=["Close"]).run()
        return
    screens = Screens(Fuzzer(HOME))
    screens.plans.run(tick(screens))


if __name__ == "__main__":
    main()
