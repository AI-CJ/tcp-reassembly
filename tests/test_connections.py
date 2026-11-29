import unittest
from unittest.mock import patch

from capture import Segment
from reassemble import recover_connections


def segment(src, dst, seq, payload):
    return Segment(1, src, dst, seq, 16, payload)


class ConnectionTests(unittest.TestCase):
    def test_interleaved_ports_and_reverse_direction(self):
        first = ("192.0.2.1", 49152)
        second = ("192.0.2.1", 49153)
        server = ("192.0.2.2", 8000)
        packets = [segment(first, server, 102, b"C"), segment(second, server, 100, b"x"),
                   segment(server, first, 100, b"!"), segment(first, server, 100, b"AB"),
                   segment(second, server, 102, b"z"), segment(first, server, 102, b"C")]
        rows = list(recover_connections(packets))
        self.assertEqual(len(rows), 3)
        by_direction = {(r["source"], r["destination"]): r for r in rows}
        a = by_direction[first, server]
        b = by_direction[second, server]
        reverse = by_direction[server, first]
        self.assertEqual(a["connection"], reverse["connection"])
        self.assertNotEqual(a["connection"], b["connection"])
        self.assertEqual(a["records"], [dict(kind="data", start=100, end=103, hex="414243")])
        self.assertEqual(a["diagnostics"]["repeated_bytes"], 1)
        self.assertEqual(reverse["records"][0]["hex"], "21")
        self.assertEqual(b["records"][1], dict(kind="gap", start=101, end=102))

    def test_capture_limits_span_directions(self):
        a, b = ("192.0.2.1", 1), ("192.0.2.2", 2)
        packets = [segment(a, b, 1, b"ab"), segment(b, a, 1, b"cd")]
        for limit, value in [("MAX_PAYLOAD", 3), ("MAX_SEGMENTS", 1)]:
            with patch("reassemble." + limit, value), self.assertRaisesRegex(ValueError, "capture exceeds"):
                list(recover_connections(packets))

    def test_empty_segments_do_not_create_groups(self):
        self.assertEqual(list(recover_connections([segment(("a", 1), ("b", 2), 0, b"")])), [])
