import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from pocketfuzz.campaign import (
    MAX_CASES,
    MAX_FINDINGS,
    PROBE_FAILED,
    STOPPED,
    TARGET_DOWN,
    Campaign,
    Settings,
    new_run_dir,
)
from pocketfuzz.finding import load_finding
from pocketfuzz.probe import ProbeResult
from pocketfuzz.session import RECV, SEND, Message, Session
from pocketfuzz.target import Target, replay

from .helpers import LocalServer, echo

SESSION = Session("tcp", (Message(SEND, b"\x02\x00\x02hi"), Message(RECV, b"\x02\x00\x02hi")))
NO_ANSWERS = Session("tcp", (Message(SEND, b"\x02\x00\x02hi"),))  # every case goes through cleanly
FAST = dict(rate=0, timeout=0.2, probe_every=1, probe_interval=0.01, down_after=0.05, recover_wait=0.3)


class ScriptedProbe:
    """Answers with the given states in order, then keeps repeating the last one."""

    name = "scripted"

    def __init__(self, *states):
        self.states = list(states)

    def check(self):
        state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        return ProbeResult(state)


class CampaignTest(unittest.TestCase):
    def setUp(self):
        server = LocalServer(echo)
        self.addCleanup(server.close)
        self.target = server.target
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name) / "run"

    def run_campaign(self, probe, session=SESSION, **settings):
        events = []
        settings = Settings(**{**FAST, **settings})
        campaign = Campaign(session, self.target, probe, self.out, settings, events.append)
        reason = campaign.run()
        return reason, campaign, events

    def kinds(self, events):
        return [event["event"] for event in events]

    def test_healthy_target(self):
        reason, campaign, events = self.run_campaign(ScriptedProbe("ok"), max_cases=5)
        self.assertEqual(reason, MAX_CASES)
        self.assertEqual((campaign.cases_run, campaign.findings, campaign.next_case), (5, 0, 5))
        self.assertEqual(self.kinds(events), ["start", "probe", "stats", "stop"])
        self.assertEqual(events[-1]["next_case"], 5)
        logged = [json.loads(line) for line in (self.out / "events.jsonl").read_text().splitlines()]
        self.assertEqual(logged, events)

    def test_short_glitch_is_not_a_finding(self):
        reason, campaign, events = self.run_campaign(ScriptedProbe("ok", "ok", "no-reply", "ok"), max_cases=4)
        self.assertEqual((reason, campaign.findings), (MAX_CASES, 0))
        probes = [event["state"] for event in events if event["event"] == "probe"]
        self.assertEqual(probes, ["ok", "no-reply", "ok"])

    def test_refusal_counts_at_once(self):
        # A service restarted within a fraction of a second is back at the next probe.
        probe = ScriptedProbe("ok", "refused", "ok")
        reason, campaign, events = self.run_campaign(probe, max_cases=3, down_after=10, recover_wait=10)
        self.assertEqual((reason, campaign.findings), (MAX_CASES, 1))
        finding, _ = load_finding(next(e["path"] for e in events if e["event"] == "finding"))
        self.assertEqual(finding.kind, "service-died")
        self.assertLess(finding.back_after, 1)

    def test_last_cases_are_probed_before_stopping(self):
        probe = ScriptedProbe("ok", "unreachable")
        reason, campaign, _ = self.run_campaign(probe, max_cases=3, probe_every=10)
        self.assertEqual((reason, campaign.findings), (TARGET_DOWN, 1))

    def test_finding_keeps_the_probe_settings(self):
        reason, _, events = self.run_campaign(ScriptedProbe("ok", "refused"), max_cases=1)
        finding, _ = load_finding(next(e["path"] for e in events if e["event"] == "finding"))
        self.assertEqual((finding.probe, finding.timeout, finding.down_after), ("scripted", 0.2, 0.05))

    def test_target_that_stays_down(self):
        reason, campaign, events = self.run_campaign(ScriptedProbe("ok", "ok", "refused"), max_cases=10)
        self.assertEqual((reason, campaign.findings, campaign.cases_run), (TARGET_DOWN, 1, 2))
        finding_event = next(event for event in events if event["event"] == "finding")
        self.assertEqual(finding_event["kind"], "service-died")
        finding, session = load_finding(finding_event["path"])
        self.assertEqual(session, SESSION)
        self.assertIsNone(finding.back_after)
        self.assertEqual([case.number for case in finding.cases], [0, 1])
        self.assertGreaterEqual(len(finding.probes), 2)

    def test_target_that_comes_back(self):
        probe = ScriptedProbe("ok", *["no-reply"] * 12, "ok")
        reason, campaign, events = self.run_campaign(probe, max_findings=1)
        self.assertEqual((reason, campaign.findings), (MAX_FINDINGS, 1))
        self.assertEqual(self.kinds(events)[-3:], ["recovered", "stats", "stop"])
        finding, _ = load_finding(next(e["path"] for e in events if e["event"] == "finding"))
        self.assertEqual(finding.kind, "hang")
        self.assertGreaterEqual(finding.back_after, 0.05)

    def test_failing_probe_before_the_first_case(self):
        reason, campaign, _ = self.run_campaign(ScriptedProbe("unreachable"))
        self.assertEqual((reason, campaign.cases_run), (PROBE_FAILED, 0))

    def test_stop_from_another_thread(self):
        settings = Settings(**{**FAST, "rate": 50})
        campaign = Campaign(SESSION, self.target, ScriptedProbe("ok"), self.out, settings)
        campaign.pause()
        thread = threading.Thread(target=campaign.run)
        thread.start()
        self.assertTrue(campaign.paused)
        campaign.stop()  # a paused campaign stops too
        thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertIn(f'"reason": "{STOPPED}"', (self.out / "events.jsonl").read_text())

    def test_pause_during_the_rate_wait_holds_the_next_case(self):
        settings = Settings(**{**FAST, "rate": 4})
        campaign = Campaign(SESSION, self.target, ScriptedProbe("ok"), self.out, settings)
        thread = threading.Thread(target=campaign.run)
        thread.start()
        try:
            deadline = time.monotonic() + 5
            while campaign.cases_run == 0 and time.monotonic() < deadline:
                time.sleep(0.01)
            campaign.pause()  # while the worker waits 0.25 s for the next case
            time.sleep(0.5)
            self.assertEqual(campaign.cases_run, 1)
        finally:
            campaign.stop()
            thread.join(5)
        self.assertEqual(campaign.cases_run, 1)

    def test_last_case_is_probed_without_waiting_for_the_rate(self):
        started = time.monotonic()
        probe = ScriptedProbe("ok", "refused")  # only the final probe sees the refusal
        reason, campaign, _ = self.run_campaign(probe, NO_ANSWERS, max_cases=1, probe_every=2, rate=0.2)
        self.assertEqual((reason, campaign.findings), (TARGET_DOWN, 1))
        self.assertLess(time.monotonic() - started, 2)

    def test_stop_during_the_last_case_skips_the_final_probe(self):
        def replay_then_stop(*args):
            result = replay(*args)
            campaign.stop()  # pressed while the last case was out
            return result

        settings = Settings(**{**FAST, "max_cases": 1, "probe_every": 2})
        campaign = Campaign(NO_ANSWERS, self.target, ScriptedProbe("ok", "refused"), self.out, settings)
        with mock.patch("pocketfuzz.campaign.replay", replay_then_stop):
            self.assertEqual((campaign.run(), campaign.cases_run, campaign.findings), (STOPPED, 1, 0))

    def test_stop_names_the_seed_to_resume_with(self):
        _, _, events = self.run_campaign(ScriptedProbe("ok"), max_cases=2, seed=7)
        self.assertEqual((events[-1]["seed"], events[-1]["next_case"]), (7, 2))

    def test_pause_after_stop_is_ignored(self):
        campaign = Campaign(SESSION, self.target, ScriptedProbe("ok"), self.out, Settings(**FAST))
        campaign.stop()
        campaign.pause()
        self.assertFalse(campaign.paused)

    def test_new_run_dir_is_unused(self):
        first = new_run_dir(self.out, "tlv")
        first.mkdir(parents=True)
        second = new_run_dir(self.out, "tlv")
        self.assertEqual(second.name, first.name + "-2")
        self.assertTrue(first.name.endswith("-tlv"))

    def test_output_directory_is_used_once(self):
        self.run_campaign(ScriptedProbe("ok"), max_cases=1)
        with self.assertRaises(FileExistsError):
            self.run_campaign(ScriptedProbe("ok"), max_cases=1)

    def test_transport_must_match(self):
        with self.assertRaises(ValueError):
            Campaign(SESSION, Target("127.0.0.1", 9, "udp"), ScriptedProbe("ok"), self.out)


class SettingsTest(unittest.TestCase):
    def test_rejects_bad_values(self):
        for bad in (
            dict(rate=-1),
            dict(timeout=0),
            dict(probe_every=0),
            dict(keep=0),
            dict(down_after=5, recover_wait=1),
            dict(start_case=-1),
            dict(down_after=float("nan")),
            dict(timeout=float("inf")),
            dict(keep=1.5),
            dict(seed=True),
            dict(seed=None),
            dict(max_cases=2.0),
            dict(rate="1"),
            dict(max_cases=0),
            dict(max_findings=-1),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                Settings(**bad)


if __name__ == "__main__":
    unittest.main()
