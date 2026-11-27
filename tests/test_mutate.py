import unittest

from pocketfuzz.mutate import (
    BOUNDARY,
    MAX_MESSAGE,
    OPERATORS,
    SAME_LENGTH,
    Case,
    Change,
    Rng,
    bit_flip,
    boundary,
    byte_set,
    delete_chunk,
    insert_bytes,
    length_field,
    make_case,
    make_change,
    repeat_chunk,
    splice,
    truncate,
)
from pocketfuzz.session import RECV, SEND, Message, Session

TLV = bytes.fromhex("03 0009 6b65793d76616c7565")
SESSION = Session(
    "tcp",
    (
        Message(SEND, bytes.fromhex("01 0000")),
        Message(RECV, b"\x01\x00\x05hello"),
        Message(SEND, TLV),
        Message(RECV, b"\x03\x00\x06stored"),
    ),
)


class RngTest(unittest.TestCase):
    def test_same_key_same_numbers(self):
        a, b = Rng(7, 3), Rng(7, 3)
        self.assertEqual([a.below(1000) for _ in range(50)], [b.below(1000) for _ in range(50)])

    def test_different_cases_differ(self):
        a, b = Rng(7, 3), Rng(7, 4)
        self.assertNotEqual([a.below(1000) for _ in range(20)], [b.below(1000) for _ in range(20)])

    def test_below_stays_in_range_and_covers_it(self):
        rng = Rng(1, 1)
        values = {rng.below(6) for _ in range(500)}
        self.assertEqual(values, set(range(6)))

    def test_fixed_output(self):
        # Pins the derivation: changing it would break replaying old seeds.
        rng = Rng(42, 7)
        self.assertEqual([rng.below(256) for _ in range(4)], [99, 249, 143, 74])


class MakeCaseTest(unittest.TestCase):
    def test_deterministic(self):
        for number in range(100):
            self.assertEqual(make_case(SESSION, 5, number), make_case(SESSION, 5, number))

    def test_changes_only_send_messages(self):
        for number in range(300):
            case = make_case(SESSION, 9, number)
            self.assertIn(case.index, SESSION.send_indices)
            self.assertNotEqual(case.data, SESSION.messages[case.index].data)

    def test_uses_every_operator(self):
        used = {make_case(SESSION, 2, number).operator for number in range(500)}
        self.assertEqual(used, set(OPERATORS))

    def test_empty_message_still_changes(self):
        session = Session("udp", (Message(SEND, b""),))
        for number in range(50):
            self.assertNotEqual(make_case(session, 1, number).data, b"")

    def test_fixed_case(self):
        # Pins the derivation of a whole case.
        expected = {"number": 7, "index": 2, "operator": "repeat", "hex": "0300096b65793d76616c76616c7565"}
        self.assertEqual(make_case(SESSION, 42, 7).to_json(), expected)

    def test_case_messages_and_json(self):
        case = make_case(SESSION, 3, 11)
        messages = case.messages(SESSION)
        self.assertEqual(messages[case.index].data, case.data)
        self.assertEqual(Case.from_json(case.to_json()), case)


class OperatorTest(unittest.TestCase):
    def test_bit_flip_changes_one_bit(self):
        for seed in range(50):
            out = bit_flip(Rng(seed, 0), TLV, [])
            diff = sum(bin(a ^ b).count("1") for a, b in zip(TLV, out))
            self.assertEqual(diff, 1)

    def test_byte_set_changes_one_byte(self):
        for seed in range(50):
            out = byte_set(Rng(seed, 0), TLV, [])
            self.assertEqual(sum(a != b for a, b in zip(TLV, out)), 1)

    def test_boundary_writes_a_boundary_value(self):
        values = {v.to_bytes(w, e) for w, vs in BOUNDARY.items() for v in vs for e in ("big", "little")}
        for seed in range(50):
            out = boundary(Rng(seed, 0), TLV, [])
            self.assertEqual(len(out), len(TLV))
            self.assertTrue(any(value in out for value in values))

    def test_length_field_finds_the_tlv_length(self):
        for seed in range(50):
            out = length_field(Rng(seed, 0), TLV, [])
            self.assertEqual(out[0], TLV[0])
            self.assertEqual(out[3:], TLV[3:])

    def test_length_field_skips_messages_without_one(self):
        self.assertIsNone(length_field(Rng(1, 1), b"\x00\x00\x00", []))

    def test_truncate_delete_insert_repeat_change_length(self):
        for seed in range(50):
            rng = Rng(seed, 0)
            self.assertTrue(TLV.startswith(truncate(rng, TLV, [])))
            self.assertLess(len(delete_chunk(rng, TLV, [])), len(TLV))
            self.assertGreater(len(insert_bytes(rng, TLV, [])), len(TLV))
            self.assertGreater(len(repeat_chunk(rng, TLV, [])), len(TLV))

    def test_udp_messages_stay_within_a_datagram(self):
        session = Session("udp", (Message(SEND, bytes(MAX_MESSAGE - 4)), Message(SEND, b"x" * 9000)))
        for number in range(200):
            self.assertLessEqual(len(make_case(session, 1, number).data), MAX_MESSAGE)

    def test_tcp_messages_may_grow(self):
        session = Session("tcp", (Message(SEND, bytes(MAX_MESSAGE + 1000)),))
        grown = [make_case(session, 1, number).data for number in range(200)]
        self.assertTrue(any(len(data) > MAX_MESSAGE + 1000 for data in grown))

    def test_splice_needs_a_different_message(self):
        self.assertIsNone(splice(Rng(1, 1), TLV, [TLV]))
        self.assertIsNone(splice(Rng(1, 1), TLV, []))

    def test_operators_leave_empty_input_alone_or_grow_it(self):
        for name, operator in OPERATORS.items():
            out = operator(Rng(1, 1), b"", [b"xyz"])
            if name in ("insert", "splice"):
                self.assertIsNotNone(out, name)
            else:
                self.assertIsNone(out, name)


class ChangeTest(unittest.TestCase):
    def test_a_change_keeps_the_length_and_is_reproducible(self):
        for number in range(1, 200):
            change = make_change(7, number, TLV)
            self.assertIn(change.operator, SAME_LENGTH)
            self.assertEqual((change.number, change.before, len(change.after)), (number, TLV, len(TLV)))
            self.assertNotEqual(change.after, TLV)
            self.assertEqual(make_change(7, number, TLV), change)

    def test_round_trip(self):
        change = make_change(7, 1, TLV)
        self.assertEqual(Change.from_json(change.to_json()), change)
        self.assertEqual(change.brief(), {"number": 1, "operator": change.operator})

    def test_a_replay_sends_the_changed_payload_alone(self):
        change = make_change(7, 1, TLV)
        self.assertEqual(change.messages(SESSION), (Message(SEND, change.after),))


if __name__ == "__main__":
    unittest.main()
