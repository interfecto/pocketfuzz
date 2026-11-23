"""Step 2 acceptance: with a fixed seed, a campaign from the normal TLV session finds each planted
bug within a bounded number of cases, classifies it, and the saved trigger case reproduces it.
The same run against a server without bugs finds nothing."""

import contextlib
import io
import tempfile
import time
import unittest
from pathlib import Path

from pocketfuzz.campaign import MAX_CASES, MAX_FINDINGS, TARGET_DOWN, Campaign, Settings, reproduce
from pocketfuzz.cli import main
from pocketfuzz.finding import load_finding
from pocketfuzz.probe import make_probe
from pocketfuzz.session import load_session

from .helpers import TLV_SESSION, BuggyServer

SEED = 1
BOUND = 200  # cases; seed 1 finds A at case 6, B at 152 and C at 16
TIMEOUT = 0.1
SETTINGS = dict(
    seed=SEED, max_cases=BOUND, rate=0, timeout=TIMEOUT, probe_interval=0.1, down_after=0.5, recover_wait=4.5
)
RESTART_DELAY = 3.0


class EndToEndTest(unittest.TestCase):
    def setUp(self):
        self.session = load_session(TLV_SESSION)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def server(self, bugs):
        server = BuggyServer(bugs, restart_delay=RESTART_DELAY)
        self.addCleanup(server.stop)
        return server

    def campaign(self, bugs, **settings):
        server = self.server(bugs)
        probe = make_probe("session", server.target, self.session, TIMEOUT)
        events = []
        out = self.tmp / f"run-{bugs or 'none'}"
        settings = Settings(**{**SETTINGS, **settings})
        campaign = Campaign(self.session, server.target, probe, out, settings, events.append)
        started, cpu = time.monotonic(), time.process_time()
        reason = campaign.run()
        self.assertLess((time.process_time() - cpu) / (time.monotonic() - started), 0.5, "CPU above 50 %")
        findings = [load_finding(event["path"]) for event in events if event["event"] == "finding"]
        return reason, campaign, [finding for finding, _ in findings]

    def assert_reproduces(self, bugs, finding):
        server = self.server(bugs)
        probe = make_probe("session", server.target, self.session, TIMEOUT)
        trigger = finding.cases[-1:]
        failure = reproduce(
            self.session, trigger, server.target, probe, TIMEOUT, down_after=0.5, wait=2.0, interval=0.1
        )
        self.assertIsNotNone(failure, "the trigger case did not reproduce the failure")
        self.assertEqual(failure.state, finding.state, "the trigger case failed differently")
        return failure

    def test_a_crash(self):
        reason, campaign, findings = self.campaign("A")
        self.assertEqual(reason, TARGET_DOWN)
        self.assertLessEqual(campaign.cases_run, BOUND)
        (finding,) = findings
        self.assertEqual(finding.kind, "service-died")
        self.assertIsNone(finding.back_after)
        self.assert_reproduces("A", finding)

    def test_b_hang(self):
        reason, _, findings = self.campaign("B")
        self.assertEqual(reason, TARGET_DOWN)
        (finding,) = findings
        self.assertEqual(finding.kind, "hang")
        self.assertIn(b"\xff\xff", finding.trigger.data)
        self.assertEqual(self.assert_reproduces("B", finding).state, "no-reply")

    def test_c_reboot(self):
        reason, _, findings = self.campaign("C", max_findings=1)
        self.assertEqual(reason, MAX_FINDINGS)
        (finding,) = findings
        self.assertEqual(finding.kind, "service-died")
        self.assertGreaterEqual(finding.back_after, RESTART_DELAY)
        self.assertLess(finding.back_after, SETTINGS["recover_wait"])
        self.assert_reproduces("C", finding)

    def test_no_bugs_no_findings(self):
        reason, campaign, findings = self.campaign("")
        self.assertEqual((reason, campaign.cases_run, findings), (MAX_CASES, BOUND, []))

    def test_cli_run_show_and_replay(self):
        server = self.server("C")
        out = self.tmp / "cli-run"
        args = [
            "run", str(TLV_SESSION), str(server.target), "--yes", "--out", str(out), "--seed", str(SEED),
            "--max-findings", "1", "--rate", "0", "--timeout", str(TIMEOUT), "--probe-interval", "0.1",
            "--down-after", "0.5", "--recover-wait", "4.5",
        ]
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(main(args), 0)
        self.assertIn("FINDING 1: service died, host alive", printed.getvalue())
        (finding_path,) = (out / "findings").iterdir()

        with contextlib.redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(main(["show", str(finding_path)]), 0)
        self.assertIn("Finding 1 · service died, host alive, back after", printed.getvalue())

        time.sleep(0.5)  # the server is back after the campaign's recovery wait; let it settle
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            code = main(["replay", str(finding_path), "--yes", "--timeout", str(TIMEOUT), "--wait", "2"])
        self.assertEqual(code, 0, printed.getvalue())
        self.assertIn("reproduced", printed.getvalue())


if __name__ == "__main__":
    unittest.main()
