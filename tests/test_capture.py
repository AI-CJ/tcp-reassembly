import io
import unittest

import dpkt

from capture import read_segments
from examples.make_capture import write_example


def example():
    file = io.BytesIO()
    write_example(file)
    return file.getvalue()


def capture(*frames, linktype=dpkt.pcap.DLT_EN10MB):
    file = io.BytesIO()
    writer = dpkt.pcap.Writer(file, linktype=linktype)
    for raw in frames:
        writer.writepkt(raw, ts=1)
    file.seek(0)
    return file


class CaptureTests(unittest.TestCase):
    def test_midstream_direction_sequence_and_binary_payload(self):
        rows = list(read_segments(io.BytesIO(example())))
        self.assertEqual([s.frame for s in rows], [1, 2, 3])
        self.assertEqual([s.sequence for s in rows], [100, 700, 106])
        self.assertEqual([s.payload for s in rows], [b"hello ", b"ok", b"world\x00"])
        self.assertEqual(rows[0].source, ("192.0.2.1", 49152))
        self.assertEqual(rows[0].destination, ("192.0.2.2", 8000))
        self.assertEqual(rows[1].source, rows[0].destination)
        self.assertEqual(rows[1].destination, rows[0].source)

    def test_empty_capture_and_unrelated_frame(self):
        self.assertEqual(list(read_segments(capture())), [])
        self.assertEqual(list(read_segments(capture(bytes(14)))), [])

    def test_truncation_and_link_type(self):
        with self.assertRaisesRegex(ValueError, "incomplete"):
            list(read_segments(io.BytesIO(example()[:-1])))
        with self.assertRaisesRegex(ValueError, "Ethernet link type"):
            list(read_segments(capture(linktype=dpkt.pcap.DLT_RAW)))

    def test_snaplen_cut_and_fragment(self):
        raw = next(iter(dpkt.pcap.Reader(io.BytesIO(example()))))[1]
        with self.assertRaisesRegex(ValueError, "IPv4 length"):
            list(read_segments(capture(raw[:-1])))
        frame = dpkt.ethernet.Ethernet(raw)
        frame.data.mf = 1
        with self.assertRaisesRegex(ValueError, "fragmented"):
            list(read_segments(capture(bytes(frame))))

    def test_padding_after_empty_ack_is_excluded(self):
        raw = next(iter(dpkt.pcap.Reader(io.BytesIO(example()))))[1]
        frame = dpkt.ethernet.Ethernet(raw)
        frame.data.data.data = b""
        frame.data.sum = 0
        [segment] = read_segments(capture(bytes(frame) + bytes(12)))
        self.assertEqual(segment.flags, dpkt.tcp.TH_ACK)
        self.assertEqual(segment.payload, b"")

    def test_oversized_record_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "65535-byte limit"):
            list(read_segments(capture(bytes(65536))))
