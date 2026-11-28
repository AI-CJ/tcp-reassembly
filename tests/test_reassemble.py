import io
from itertools import permutations
import unittest
from unittest.mock import patch

from capture import Segment, read_segments
from examples.make_capture import write_example
from reassemble import records, recover

CLIENT = ("192.0.2.1", 49152)
SERVER = ("192.0.2.2", 8000)


def part(seq, data, flags=16):
    return Segment(1, CLIENT, SERVER, seq, flags, data)


class ReassemblyTests(unittest.TestCase):
    def test_saved_capture_in_each_direction(self):
        file = io.BytesIO()
        write_example(file)
        for src, dst, expected in [(CLIENT, SERVER, [(100, b"hello world\x00")]),
                                   (SERVER, CLIENT, [(700, b"ok")])]:
            file.seek(0)
            self.assertEqual(recover(read_segments(file), src, dst), expected)

    def test_all_orders_preserve_exact_bytes(self):
        parts = [part(100, b"A"), part(101, b"\x00\xff"), part(103, b"D")]
        for order in permutations(parts):
            self.assertEqual(recover(order, CLIENT, SERVER), [(100, b"A\x00\xffD")])

    def test_gap_has_absolute_exclusive_end(self):
        runs = recover([part(106, b"z"), part(100, b"ab")], CLIENT, SERVER)
        self.assertEqual(list(records(runs)), [
            dict(kind="data", start=100, end=102, hex="6162"),
            dict(kind="gap", start=102, end=106),
            dict(kind="data", start=106, end=107, hex="7a"),
        ])

    def test_syn_consumes_one_position_and_empty_payload_consumes_no_buffer(self):
        self.assertEqual(recover([part(4, b"ab", flags=2), part(7, b"c")], CLIENT, SERVER),
                         [(5, b"abc")])
        self.assertEqual(recover([part(77, b"")], CLIENT, SERVER), [])

    def test_unsupported_ranges(self):
        for parts in [[part(0xffffffff, b"ab")], [part(0xfffffffe, b"x"), part(0, b"y")],
                      [part(100, b"ab"), part(101, b"c")]]:
            with self.assertRaises(ValueError):
                recover(parts, CLIENT, SERVER)

    def test_limits_accept_exact_boundary(self):
        with patch("reassemble.MAX_SEGMENTS", 2), patch("reassemble.MAX_PAYLOAD", 3):
            parts = [part(10, b"ab"), part(12, b"c")]
            self.assertEqual(recover(parts, CLIENT, SERVER), [(10, b"abc")])
            for over in [[part(10, b"four")], [part(i, b"x") for i in range(3)]]:
                with self.assertRaisesRegex(ValueError, "limit"):
                    recover(over, CLIENT, SERVER)
