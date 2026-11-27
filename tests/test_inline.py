"""Inline campaigns against the buggy test server, with tests/fake_relay.py in the relay's place:
the campaign's side of inline mode, without a bridge. tests/test_inline_lab.py runs both sides."""

import contextlib
import io
import json
import os
import signal
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from pocketfuzz.campaign import ERROR, MAX_CASES, MAX_FINDINGS, STOPPED, Settings
from pocketfuzz.cli import main
from pocketfuzz.finding import load_finding
from pocketfuzz.inline import LOG, InlineCampaign, RelayError
from pocketfuzz.mutate import Change
from pocketfuzz.probe import make_probe
from pocketfuzz.target import Target

from .helpers import TLV_SESSION, BuggyServer

FAKE_RELAY = [sys.executable, "-m", "tests.fake_relay"]  # the campaign starts it in the repository
SEED = 3  # the fake relay's case 22 sets the top bit of the message type, which is bug C
ADDRESS = "127.0.0.2/8"
SETTINGS = dict(seed=SEED, timeout=0.2, probe_interval=0.05, down_after=0.3, recover_wait=10.0)


class InlineCampaignTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name) / "run"
        patch = mock.patch("pocketfuzz.inline.relay_command", lambda: FAKE_RELAY)
        patch.start()
        self.addCleanup(patch.stop)
        self.events = []

    def campaign(self, bugs="", **settings):
        server = BuggyServer(bugs, restart_delay=1.0)
        self.addCleanup(server.stop)
        probe = make_probe("connect", server.target, None, 0.2)
        settings = Settings(**{**SETTINGS, **settings})
        ports, listener = ("end0", "end1"), self.events.append
        return InlineCampaign(server.target, ports, ADDRESS, probe, self.out, settings, listener)

    def kinds(self):
        return [event["event"] for event in self.events]

    def commands(self):
        """What the campaign told the relay, in order."""
        return (self.out / LOG).read_text().splitlines()

    def test_a_change_that_reboots_the_target_becomes_a_finding(self):
        campaign = self.campaign("C", max_findings=1)
        self.assertEqual(campaign.run(), MAX_FINDINGS)
        (path,) = [event["path"] for event in self.events if event["event"] == "finding"]
        finding, session = load_finding(path)
        self.assertIsNone(session)
        self.assertEqual(finding.kind, "service-died")
        self.assertGreater(finding.back_after, 0.5)
        self.assertTrue(all(isinstance(case, Change) for case in finding.cases))
        # The trigger is among the cases since the last good probe, which are 10 at most.
        trigger = next(case for case in finding.cases[-10:] if case.number == 22)
        self.assertEqual((trigger.before, trigger.after), (b"\x02\x00\x05hello", b"\xee\x00\x05hello"))
        self.assertEqual(self.events[0]["inline"], ["end0", "end1"])
        self.assertIn("recovered", self.kinds())
        # The relay got its changes ten at a time, and none from the failed probe on.
        commands = self.commands()
        self.assertEqual((commands[0], commands[-1]), ("allow 10", "allow 0"))
        self.assertEqual(set(commands), {"allow 10", "allow 0"})

    def test_the_finding_replays_on_its_own(self):
        campaign = self.campaign("C", max_findings=1)
        campaign.run()
        (path,) = [event["path"] for event in self.events if event["event"] == "finding"]
        with contextlib.redirect_stdout(io.StringIO()) as output:
            code = main(["replay", path, "--all", "--yes", "--wait", "2"])
        self.assertEqual(code, 0, output.getvalue())
        self.assertIn("reproduced: service died", output.getvalue())

    def test_fuzzing_goes_on_after_the_target_came_back(self):
        campaign = self.campaign("C", max_findings=2)
        self.assertEqual(campaign.run(), MAX_FINDINGS)
        self.assertEqual(self.kinds().count("recovered"), 2)
        commands = self.commands()
        self.assertGreaterEqual(commands.count("allow 0"), 2)
        self.assertLess(commands.index("allow 0"), len(commands) - 1 - commands[::-1].index("allow 10"))

    def test_a_healthy_target_gives_no_finding_and_max_cases_is_exact(self):
        campaign = self.campaign(max_cases=33)
        self.assertEqual(campaign.run(), MAX_CASES)
        self.assertEqual(campaign.cases_run, 33)
        self.assertNotIn("finding", self.kinds())
        stop = self.events[-1]
        self.assertEqual((stop["event"], stop["cases"]), ("stop", 33))
        self.assertEqual(self.commands()[-1], "allow 0")

    def test_pause_holds_the_relay_and_stop_ends_it(self):
        campaign = self.campaign()
        thread = threading.Thread(target=campaign.run)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(campaign.stop)
        self.wait_for(lambda: campaign.cases_run >= 5)
        campaign.pause()
        time.sleep(0.5)  # what the relay was allowed just before is taken back within a moment
        held = campaign.cases_run
        time.sleep(0.3)
        self.assertEqual(campaign.cases_run, held)
        self.assertEqual(self.commands()[-1], "allow 0")
        campaign.resume()
        self.wait_for(lambda: campaign.cases_run > held)
        campaign.stop()
        thread.join()
        self.assertEqual(self.events[-1]["reason"], STOPPED)
        self.assertIsNotNone(campaign._relay.poll(), "the relay still runs")

    def test_a_resume_lets_the_relay_go_on_at_once(self):
        campaign = self.campaign(probe_interval=30.0)  # the next probe by the clock is far away
        thread = threading.Thread(target=campaign.run)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(campaign.stop)
        self.wait_for(lambda: campaign.cases_run >= 1)
        campaign.pause()
        time.sleep(0.5)
        held = campaign.cases_run
        campaign.resume()
        self.wait_for(lambda: campaign.cases_run > held)

    def test_a_relay_that_cannot_start_ends_the_campaign_with_its_error(self):
        campaign = self.campaign()
        with mock.patch.dict(os.environ, FAKE_RELAY="broken"), self.assertRaises(RelayError) as raised:
            campaign.run()
        self.assertEqual(str(raised.exception), "the relay ended: RuntimeError: no link on end1")
        stop = self.events[-1]
        self.assertEqual((stop["reason"], stop["error"]), (ERROR, str(raised.exception)))

    def test_a_relay_that_cannot_set_the_network_back_is_an_error(self):
        campaign = self.campaign(max_cases=3)
        with mock.patch.dict(os.environ, FAKE_RELAY="untidy"), self.assertRaises(RelayError) as raised:
            campaign.run()
        self.assertIn("didn't set everything back: RuntimeError: nmcli device", str(raised.exception))
        self.assertEqual(self.events[-1]["reason"], ERROR)

    def test_the_address_has_to_reach_the_target(self):
        for address in ("127.0.0.2", "192.168.1.250/24", "nonsense"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                InlineCampaign(Target("127.0.0.1", 9), ("end0", "end1"), address, None, self.out)

    def test_the_command_line_runs_a_campaign(self):
        server = BuggyServer("C", restart_delay=1.0)
        self.addCleanup(server.stop)
        arguments = ["inline", "end0", "end1", str(server.target), "--address", ADDRESS, "--every", "1"]
        arguments += ["--seed", str(SEED), "--max-findings", "1", "--out", str(self.out), "--yes"]
        arguments += ["--timeout", "0.2", "--probe-interval", "0.05", "--down-after", "0.3"]
        with contextlib.redirect_stdout(io.StringIO()) as output:
            code = main(arguments)
        text = output.getvalue()
        self.assertEqual(code, 0, text)
        self.assertIn("This changes live traffic to 127.0.0.1", text)
        self.assertIn("inline between end0 and end1, one packet in 1 changed", text)
        self.assertIn("FINDING 1: service died, host alive", text)
        self.assertIn("stopped (max-findings)", text)
        events = [json.loads(line) for line in (self.out / "events.jsonl").read_text().splitlines()]
        self.assertEqual(events[0]["every"], 1)

    def test_ctrl_c_twice_stops_the_command_line_in_order(self):
        server = BuggyServer("", restart_delay=1.0)
        self.addCleanup(server.stop)
        arguments = ["inline", "end0", "end1", str(server.target), "--address", ADDRESS]
        arguments += ["--out", str(self.out), "--yes", "--probe-interval", "0.05"]

        def interrupt():
            os.kill(os.getpid(), signal.SIGINT)
            os.kill(os.getpid(), signal.SIGINT)

        timer = threading.Timer(1.0, interrupt)
        timer.start()
        self.addCleanup(timer.cancel)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            code = main(arguments)
        self.assertEqual(code, 0, output.getvalue())
        self.assertIn("stopped (stopped)", output.getvalue())
        self.assertEqual(self.commands()[-1], "allow 0")

    def test_the_command_line_refuses_udp_with_a_tcp_session(self):
        arguments = ["inline", "end0", "end1", "127.0.0.1:9", "--address", ADDRESS, "--yes"]
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            code = main([*arguments, "--udp", "--session", str(TLV_SESSION)])
        self.assertEqual((code, errors.getvalue()), (2, "pocketfuzz: --udp, but the session is tcp\n"))

    def wait_for(self, condition, seconds=5.0):
        deadline = time.monotonic() + seconds
        while not condition():
            self.assertLess(time.monotonic(), deadline, "timed out")
            time.sleep(0.01)

