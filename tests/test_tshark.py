import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from capture import read_segments
from examples.make_capture import write_example
from reassemble import recover_connections


@unittest.skipUnless(shutil.which("tshark"), "install TShark to compare stream bytes")
class TSharkComparison(unittest.TestCase):
    def test_complete_example_matches_follow_stream(self):
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "example.pcap"
            with capture.open("wb") as file:
                write_example(file)
            result = subprocess.run(
                ["tshark", "-n", "-r", str(capture), "-q", "-z", "follow,tcp,raw,0"],
                check=True, text=True, capture_output=True,
            )
            with capture.open("rb") as file:
                directions = list(recover_connections(read_segments(file)))

        client = ("192.0.2.1", 49152)
        server = ("192.0.2.2", 8000)
        expected = {client: b"hello world\x00", server: b"ok"}
        lines = result.stdout.splitlines()
        self.assertIn("Node 0: 192.0.2.1:49152", lines)
        self.assertIn("Node 1: 192.0.2.2:8000", lines)
        followed = {client: bytearray(), server: bytearray()}
        for line in lines:
            if re.fullmatch(r"\t?(?:[0-9a-fA-F]{2})+", line):
                sender = server if line.startswith("\t") else client
                followed[sender].extend(bytes.fromhex(line))

        self.assertEqual(followed, expected)
        self.assertEqual(len(directions), 2)
        self.assertEqual({direction["source"] for direction in directions}, set(expected))
        for direction in directions:
            record, = direction["records"]
            self.assertEqual(record["kind"], "data")
            self.assertEqual(bytes.fromhex(record["hex"]), followed[direction["source"]])
