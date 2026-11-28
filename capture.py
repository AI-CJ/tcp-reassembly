"""Inspect TCP segments in a saved Ethernet PCAP."""
import argparse
from dataclasses import dataclass
from ipaddress import IPv4Address
from pathlib import Path

import dpkt


class RecordReader:
    """Limit individual reads requested by dpkt and reject partial records."""

    def __init__(self, file):
        self.file = file

    def read(self, size):
        if size > 65535:
            raise ValueError("capture record exceeds the 65535-byte limit")
        data = self.file.read(size)
        if data and len(data) != size:
            raise ValueError("incomplete PCAP header or record")
        return data


@dataclass(frozen=True)
class Segment:
    frame: int
    source: tuple[str, int]
    destination: tuple[str, int]
    sequence: int
    flags: int
    payload: bytes


def read_segments(file):
    reader = dpkt.pcap.Reader(RecordReader(file))
    if reader.datalink() != dpkt.pcap.DLT_EN10MB:
        raise ValueError("expected Ethernet link type")
    for number, (_, raw) in enumerate(reader, 1):
        if len(raw) < 14:
            raise ValueError(f"frame {number}: incomplete Ethernet header")
        if raw[12:14] != b'\x08\x00':
            continue
        ip = dpkt.ip.IP(raw[14:])
        if ip.v != 4 or not ip.hl * 4 <= ip.len <= len(raw) - 14:
            raise ValueError(f"frame {number}: inconsistent IPv4 length or version")
        if ip.p != dpkt.ip.IP_PROTO_TCP:
            continue
        if ip.mf or ip.offset:
            raise ValueError(f"frame {number}: fragmented TCP datagram")
        tcp = ip.data
        if not isinstance(tcp, dpkt.tcp.TCP) or tcp.off * 4 > ip.len - ip.hl * 4:
            raise ValueError(f"frame {number}: incomplete TCP header")
        yield Segment(number, (str(IPv4Address(ip.src)), tcp.sport),
                      (str(IPv4Address(ip.dst)), tcp.dport), tcp.seq, tcp.flags, tcp.data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    args = parser.parse_args()
    try:
        with args.pcap.open("rb") as file:
            for segment in read_segments(file):
                src, sport = segment.source
                dst, dport = segment.destination
                print(f"{segment.frame} {src}:{sport} -> {dst}:{dport} "
                      f"seq={segment.sequence} flags=0x{segment.flags:02x} bytes={len(segment.payload)}")
    except (OSError, ValueError, dpkt.UnpackError) as error:
        parser.exit(1, f"{args.pcap}: {error}\n")
