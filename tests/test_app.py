"""The FlipCTL app, driven key by key through a stand-in for the panel's flipctl module, against
the buggy test server."""

import importlib.util
import json
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from .helpers import ROOT, TLV_SESSION, BuggyServer

STUBS = Path(__file__).parent / "stubs"
SETTINGS = dict(seed=1, rate=0, timeout=0.1, probe_interval=0.1, down_after=0.5, recover_wait=4.5)


def load_app():
    """The app module, with the stand-in flipctl and the engine of this checkout."""
    if str(STUBS) not in sys.path:
        sys.path.insert(0, str(STUBS))
    spec = importlib.util.spec_from_file_location("fuzzer_app", ROOT / "app" / "fuzzer.fap.py")
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict("os.environ", {"POCKETFUZZ_HOME": str(ROOT)}):
        spec.loader.exec_module(module)
    return module


app = load_app()
flipctl = app.flipctl
Key = flipctl.Key


def press(*keys):
    for key in keys:
        flipctl.press(key)


class AppTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        (self.home / "campaigns").mkdir()

    def open_app(self, bugs="", **settings):
        server = BuggyServer(bugs, restart_delay=1.0)
        self.addCleanup(server.stop)
        plan = dict(name="TLV", session=str(TLV_SESSION), target=str(server.target), **SETTINGS, **settings)
        (self.home / "campaigns" / "tlv.json").write_text(json.dumps(plan))
        screens = app.Screens(app.Fuzzer(self.home))
        self.addCleanup(self.stop, screens.fuzzer)  # runs before the server stops
        screens.plans.show()
        return screens

    def stop(self, fuzzer):
        fuzzer.stop()
        if fuzzer.thread is not None:
            fuzzer.thread.join(30)

    def wait_for(self, fuzzer, condition, limit=60.0):
        deadline = time.monotonic() + limit
        while True:
            fuzzer.take()
            if condition():
                return
            self.assertLess(time.monotonic(), deadline, "timed out")
            time.sleep(0.05)

    def test_finding_and_replay(self):
        screens = self.open_app("C", max_findings=1)
        fuzzer = screens.fuzzer
        self.assertEqual([item["label"] for item in screens.plans.drawn], ["TLV"])
        press(Key.OK)
        self.assertIs(flipctl.showing, screens.warning)
        self.assertIn("127.0.0.1", " ".join(row["label"] for row in screens.warning.drawn))
        press(Key.RUN)  # Yes
        self.assertIs(flipctl.showing, screens.status)
        self.assertEqual(screens.status.buttons, ["Stop", "", "", "Findings", "Pause"])

        self.wait_for(fuzzer, lambda: fuzzer.stopped is not None and not fuzzer.busy)
        self.assertEqual(fuzzer.state(), "max findings")
        [finding] = fuzzer.findings
        self.assertEqual(finding["kind"], "service-died")
        self.assertIsNotNone(finding["after"])

        press(Key.EDIT)  # Findings
        self.assertEqual(screens.findings.drawn[0]["label"], "1 Service Died")
        press(Key.OK)
        self.assertIs(flipctl.showing, screens.detail)
        self.assertEqual(screens.detail.buttons[4], "Replay")
        press(Key.RUN, Key.RUN)  # Replay, then Yes on the warning
        self.assertIs(flipctl.showing, screens.detail)
        self.wait_for(fuzzer, lambda: fuzzer.replays[1] != "replaying" and not fuzzer.busy)
        self.assertEqual(fuzzer.replays[1], "reproduced")

        shutil.rmtree(finding["path"])  # a replay that fails shows why on its finding only
        with mock.patch.object(threading, "excepthook", lambda args: None):
            press(Key.RUN, Key.RUN)
            self.wait_for(fuzzer, lambda: fuzzer.replays[1] != "replaying" and not fuzzer.busy)
        self.assertEqual((fuzzer.replays[1], fuzzer.error), ("error", ""))
        screens.redraw()
        self.assertTrue(any(row["kind"] == 3 for row in screens.detail.drawn))

        press(Key.ESCAPE, Key.ESCAPE, Key.ESCAPE)  # detail -> findings -> status -> plans
        self.assertIs(flipctl.showing, screens.plans)
        first, second = screens.plans.drawn
        self.assertEqual((first["tag"], first["status"], second["label"]), ("now", "max findings", "TLV"))

    def test_an_inline_plan_runs_through_the_relay(self):
        server = BuggyServer("C", restart_delay=1.0)
        self.addCleanup(server.stop)
        plan = dict(name="TLV, live", target=str(server.target), inline="127.0.0.2/8", every=1)
        plan |= {**SETTINGS, "seed": 3, "max_findings": 1}  # the stand-in relay's case 22 is bug C
        del plan["rate"]
        (self.home / "campaigns" / "live.json").write_text(json.dumps(plan))
        fake = [sys.executable, "-m", "tests.fake_relay"]
        relay = mock.patch("pocketfuzz.inline.relay_command", lambda: fake)
        relay.start()
        self.addCleanup(relay.stop)
        screens = app.Screens(app.Fuzzer(self.home))
        fuzzer = screens.fuzzer
        self.addCleanup(self.stop, fuzzer)
        screens.plans.show()
        self.assertEqual(screens.plans.drawn[0]["status"], f"{server.target.port}/tcp inline")
        press(Key.OK)
        warning = " ".join(row["label"] for row in screens.warning.drawn)
        self.assertIn("changes live traffic to 127.0.0.1", warning)
        self.assertIn("end0 and end1 are bridged until it ends.", warning)
        press(Key.RUN)  # Yes
        self.wait_for(fuzzer, lambda: fuzzer.stopped is not None and not fuzzer.busy)
        self.assertEqual((fuzzer.state(), fuzzer.error), ("max findings", ""))
        press(Key.EDIT, Key.OK)  # Findings, then the finding
        labels = [row["label"] for row in screens.detail.drawn]
        self.assertEqual(labels[:3], ["Finding 1", "Case", "Change"])
        self.assertEqual(screens.detail.buttons[4], "")  # no Replay for a packet of a live conversation

    def test_pause_and_stop(self):
        screens = self.open_app()
        fuzzer = screens.fuzzer
        press(Key.OK, Key.RUN)
        self.wait_for(fuzzer, lambda: fuzzer.cases > 0)
        press(Key.RUN)  # Pause
        self.assertEqual((fuzzer.state(), screens.status.buttons[4]), ("paused", "Resume"))
        press(Key.ESCAPE)  # Stop, while paused
        self.assertEqual(screens.status.buttons, ["Stop", "", "", "Findings", ""])
        press(Key.RUN)  # no Pause any more: it would hold the stopping campaign
        self.wait_for(fuzzer, lambda: fuzzer.stopped is not None and not fuzzer.busy)
        self.assertEqual(fuzzer.state(), "stopped")
        screens.redraw()
        self.assertEqual(screens.status.buttons, ["Back", "", "", "Findings", ""])

    def test_no_means_nothing_is_sent(self):
        screens = self.open_app()
        press(Key.OK, Key.ESCAPE)  # the warning's No
        self.assertIs(flipctl.showing, screens.plans)
        self.assertIsNone(screens.fuzzer.campaign)

    def test_a_campaign_that_cannot_start_shows_why(self):
        screens = self.open_app()
        fuzzer = screens.fuzzer
        (self.home / "runs").write_text("")  # a file where the runs folder goes
        with mock.patch.object(threading, "excepthook", lambda args: None):  # the thread's traceback
            press(Key.OK, Key.RUN)
            self.wait_for(fuzzer, lambda: fuzzer.stopped is not None and not fuzzer.busy)
        self.assertEqual(fuzzer.state(), "error")
        screens.redraw()
        self.assertTrue(any(row["kind"] == 3 for row in screens.status.drawn))  # the error, as text

    def test_bad_plans_are_listed_as_errors(self):
        (self.home / "campaigns" / "broken.json").write_text("{")
        screens = app.Screens(app.Fuzzer(self.home))
        screens.plans.show()
        empty, error = screens.plans.drawn
        self.assertEqual(empty["label"], "No plans in campaigns/")
        self.assertTrue(error["label"].startswith("broken.json: ") and error["dim"])
        press(Key.OK)
        self.assertIs(flipctl.showing, screens.plans)


class WrapTest(unittest.TestCase):
    """Lines for Detail text rows, which are 240 px wide and drawn in Busy9px."""

    def test_the_warning_fits(self):
        # flipctl.wrap() put "...Only test devices" on the first line, 326 px in Busy9px.
        text = "This may crash or reset 127.0.0.1:54321. Only test devices you own or are authorized to test."
        lines = app.wrap(text)
        self.assertEqual(" ".join(lines), text)
        self.assertTrue(all(app.row_width(line) <= 240 for line in lines))
        self.assertEqual(lines[0], "This may crash or reset 127.0.0.1:54321.")

    def test_a_word_wider_than_a_row_is_split(self):
        word = "/home/user/pocketfuzz/sessions/a-capture-with-a-long-name.pcap"
        lines = app.wrap(word)
        self.assertGreater(len(lines), 1)
        self.assertEqual("".join(lines), word)
        self.assertTrue(all(app.row_width(line) <= 240 for line in lines))

    def test_width(self):
        self.assertEqual(app.row_width(""), 0)
        self.assertEqual(app.row_width("Ab"), 8 + 6 - 1)
        self.assertEqual(app.row_width("é"), app.row_width("?"))  # drawn as ?
        self.assertEqual(app.wrap(""), [""])


if __name__ == "__main__":
    unittest.main()
