import tempfile
import unittest
from pathlib import Path

from pocketfuzz.finding import Finding, finding_dir, load_finding, save_finding
from pocketfuzz.mutate import Case, Change
from pocketfuzz.session import RECV, SEND, Message, Session
from pocketfuzz.target import NO_REPLY, REFUSED, Target

SESSION = Session("tcp", (Message(SEND, b"\x01\x00\x00"), Message(RECV, b"ok")))


def finding(**changes):
    fields = dict(
        number=3,
        state=REFUSED,
        target=Target("127.0.0.1", 9000),
        seed=42,
        found_at=1_763_900_000.5,
        cases=[Case(10, 0, "truncate", b"\x01"), Case(11, 0, "length", b"\x01\x00\x01")],
        probe="session",
        timeout=1.0,
        down_after=3.0,
        probes=[{"time": 1_763_900_000.5, "state": "refused", "detail": ""}],
    )
    fields.update(changes)
    return Finding(**fields)


class FindingTest(unittest.TestCase):
    def test_round_trip(self):
        original = finding(back_after=3.2)
        with tempfile.TemporaryDirectory() as tmp:
            directory = finding_dir(Path(tmp), original)
            save_finding(directory, original, SESSION)
            self.assertEqual(directory.name, "003-service-died")
            self.assertEqual(sorted(p.name for p in directory.iterdir()), ["finding.json", "session.json"])
            loaded, session = load_finding(directory)
        self.assertEqual(loaded, original)
        self.assertEqual(session, SESSION)

    def test_an_inline_finding_holds_changed_packets_and_needs_no_session(self):
        original = finding(cases=[Change(4, "bitflip", b"\x01\x00", b"\x01\x80")], probe="connect")
        with tempfile.TemporaryDirectory() as tmp:
            directory = finding_dir(Path(tmp), original)
            save_finding(directory, original, None)
            self.assertEqual([p.name for p in directory.iterdir()], ["finding.json"])
            self.assertEqual(load_finding(directory), (original, None))

    def test_a_replayed_finding_without_its_session_does_not_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = finding_dir(Path(tmp), finding())
            save_finding(directory, finding(), SESSION)
            (directory / "session.json").unlink()
            with self.assertRaises(FileNotFoundError):
                load_finding(directory)

    def test_damaged_finding_is_a_value_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = finding_dir(Path(tmp), finding())
            save_finding(directory, finding(), SESSION)
            (directory / "finding.json").write_text('{"number": 3}')
            with self.assertRaisesRegex(ValueError, "not a pocketfuzz finding"):
                load_finding(directory)

    def test_labels(self):
        self.assertEqual(finding().label, "service died, host alive")
        self.assertEqual(finding(back_after=38.04).label, "service died, host alive, back after 38.0 s")
        self.assertEqual(finding(state=NO_REPLY).kind, "hang")

    def test_trigger_is_the_last_case(self):
        self.assertEqual(finding().trigger.number, 11)
        self.assertIsNone(finding(cases=[]).trigger)


if __name__ == "__main__":
    unittest.main()
