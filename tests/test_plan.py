import json
import tempfile
import unittest
from pathlib import Path

from pocketfuzz.plan import PlanError, load_plan, load_plans

from .helpers import TLV_SESSION


class PlanTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def write(self, filename, /, **fields):
        """A plan for the TLV session; a field set to None is left out."""
        plan = {"session": str(TLV_SESSION), "target": "127.0.0.1:9000", **fields}
        path = self.dir / filename
        path.write_text(json.dumps({key: value for key, value in plan.items() if value is not None}))
        return path

    def test_load(self):
        plan = load_plan(self.write("tlv.json", name="TLV server", probe="connect", timeout=0.5, seed=7))
        self.assertEqual((plan.name, plan.probe), ("TLV server", "connect"))
        self.assertEqual(str(plan.target), "127.0.0.1:9000")
        self.assertEqual(plan.target.transport, "tcp")
        settings = plan.make_settings(stats_every=1.0)
        self.assertEqual((settings.seed, settings.timeout, settings.stats_every), (7, 0.5, 1.0))

    def test_defaults_and_a_fresh_seed(self):
        plan = load_plan(self.write("tlv.json"))
        self.assertEqual((plan.name, plan.probe), ("tlv", "session"))
        seeds = {plan.make_settings().seed for _ in range(5)}
        self.assertGreater(len(seeds), 1)

    def test_plan_settings_win_over_defaults(self):
        plan = load_plan(self.write("tlv.json", stats_every=60))
        self.assertEqual(plan.make_settings(stats_every=1.0).stats_every, 60)

    def test_deeply_nested_files_are_errors(self):
        deep = "[" * 100_000 + "]" * 100_000
        (self.dir / "deep.json").write_text(deep)
        (self.dir / "plan.json").write_text(json.dumps({"session": "deep.json", "target": "127.0.0.1:9"}))
        for name in ("deep.json", "plan.json"):
            with self.subTest(name), self.assertRaises(PlanError):
                load_plan(self.dir / name)

    def test_session_is_relative_to_the_plan(self):
        (self.dir / "s.json").write_text(TLV_SESSION.read_text())
        self.assertEqual(len(load_plan(self.write("p.json", session="s.json")).session.messages), 6)

    def test_an_inline_plan(self):
        live = dict(session=None, target="192.168.1.40:554", inline="192.168.1.250/24")
        plan = load_plan(self.write("live.json", **live, every=20))
        self.assertEqual((plan.inline, plan.ports), ("192.168.1.250/24", ("end0", "end1")))
        self.assertEqual((plan.session, plan.probe, plan.target.transport), (None, "connect", "tcp"))
        self.assertEqual(plan.make_settings().every, 20)
        plan = load_plan(self.write("ports.json", **live, ports=["eth1", "eth2"]))
        self.assertEqual(plan.ports, ("eth1", "eth2"))

    def test_an_inline_plan_with_a_session_probes_with_it(self):
        plan = load_plan(self.write("live.json", inline="127.0.0.2/8"))
        self.assertEqual((plan.probe, len(plan.session.messages)), ("session", 6))
        self.assertEqual(load_plan(self.write("replayed.json")).inline, "")

    def test_rejected_inline_plans(self):
        live = dict(session=None, target="192.168.1.40:554", inline="192.168.1.250/24")
        cases = {
            "no prefix": {"inline": "192.168.1.250"},
            "no address": {"inline": ""},
            "another network": {"inline": "10.0.0.5/24"},
            "the target's own address": {"inline": "192.168.1.40/24"},
            "one port": {"ports": ["end0"]},
            "ports not names": {"ports": [0, 1]},
            "udp needs a session to probe with": {"transport": "udp"},
            "not the session's transport": {"session": str(TLV_SESSION), "transport": "udp"},
            "unknown transport": {"transport": "sctp"},
        }
        for label, change in cases.items():
            with self.subTest(label):
                with self.assertRaises(PlanError):
                    load_plan(self.write("bad.json", **{**live, **change}))

    def test_rejected_plans(self):
        cases = {
            "missing target": {"target": None},
            "neither session nor inline": {"session": None},
            "unknown key": {"targte": "x"},
            "bad probe": {"probe": "ping"},
            "bad setting": {"rate": -1},
            "bad target": {"target": "example.com:80"},
            "missing session": {"session": "nowhere.json"},
            "huge number": {"timeout": 10**400},
            "count not whole": {"keep": 1.5},
        }
        for label, change in cases.items():
            with self.subTest(label):
                with self.assertRaises(PlanError):
                    load_plan(self.write("bad.json", **change))

    def test_load_plans_sorts_and_reports(self):
        self.write("b.json", name="beta")
        self.write("a.json", name="Alpha")
        (self.dir / "broken.json").write_text("{")
        plans, errors = load_plans(self.dir)
        self.assertEqual([plan.name for plan in plans], ["Alpha", "beta"])
        self.assertEqual(len(errors), 1)
        self.assertTrue(errors[0].startswith("broken.json: "))
        self.assertEqual(load_plans(self.dir / "missing"), ([], []))


if __name__ == "__main__":
    unittest.main()
