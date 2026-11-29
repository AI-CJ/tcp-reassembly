import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from itertools import permutations

import dpkt

from examples.make_capture import write_example
from reassemble import recover, recover_with_diagnostics
from test_reassemble import CLIENT, SERVER, part


class OverlapTests(unittest.TestCase):
    def test_exact_repeat_containment_extension_and_gap(self):
        parts = [part(100, b"abc"), part(100, b"abc"), part(101, b"b"),
                 part(102, b"cde"), part(108, b"\x00")]
        runs, stats = recover_with_diagnostics(parts, CLIENT, SERVER)
        self.assertEqual(runs, [(100, b"abcde"), (108, b"\x00")])
        self.assertEqual(stats, dict(covered_segments=2, extending_overlaps=1, repeated_bytes=5))

    def test_matching_overlap_in_all_capture_orders(self):
        parts = [part(12, b"cdef"), part(10, b"abc"), part(15, b"f\xff")]
        for order in permutations(parts):
            self.assertEqual(recover(order, CLIENT, SERVER), [(10, b"abcdef\xff")])

    def test_conflict_inside_matching_prefix(self):
        for order in permutations([part(100, b"abcd"), part(101, b"bXd")]):
            with self.assertRaisesRegex(ValueError, "conflicting payload at sequence 102"):
                recover(order, CLIENT, SERVER)

    def test_cli_repeated_frame_and_conflict(self):
        original = io.BytesIO()
        write_example(original)
        original.seek(0)
        frames = [raw for _, raw in dpkt.pcap.Reader(original)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "repeated.pcap"
            cmd = [sys.executable, Path(__file__).resolve().parents[1] / "reassemble.py",
                   path, "192.0.2.1:49152", "192.0.2.2:8000"]
            for conflict in (False, True):
                repeat = dpkt.ethernet.Ethernet(frames[0])
                if conflict:
                    repeat.data.data.data = b"hellX "
                    repeat.data.data.sum = 0
                    repeat.data.sum = 0
                with path.open("wb") as file:
                    writer = dpkt.pcap.Writer(file)
                    for i, raw in enumerate([*frames, bytes(repeat)]):
                        writer.writepkt(raw, ts=i)
                result = subprocess.run(cmd, capture_output=True, text=True)
                if conflict:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("conflicting payload at sequence 104", result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(bytes.fromhex(json.loads(result.stdout)["hex"]), b"hello world\x00")
                    self.assertEqual(json.loads(result.stderr)["repeated_bytes"], 6)
