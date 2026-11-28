"""Recover observed byte ranges for one TCP direction in a saved capture."""
import argparse
import json
import operator
from ipaddress import IPv4Address
from pathlib import Path

import dpkt

from capture import read_segments


MAX_PAYLOAD = 4 * 1024 * 1024
MAX_SEGMENTS = 16384


def recover(segments, source, destination):
    """Return contiguous (sequence, bytes) runs, leaving interior holes separate."""
    pieces = []
    total = 0
    for segment in segments:
        if (segment.source, segment.destination) != (source, destination) or not segment.payload:
            continue
        start = segment.sequence + bool(segment.flags & dpkt.tcp.TH_SYN)
        total += len(segment.payload)
        if total > MAX_PAYLOAD or len(pieces) >= MAX_SEGMENTS:
            raise ValueError("direction exceeds payload or segment limit")
        if start + len(segment.payload) > 2**32:
            raise ValueError("sequence wraparound is unsupported")
        pieces.append((start, segment.payload))

    pieces.sort(key=operator.itemgetter(0))
    runs = []
    for start, payload in pieces:
        end = start + len(payload)
        if end - pieces[0][0] >= 2**31:
            raise ValueError("ambiguous sequence span")
        if runs:
            previous_start, previous_data = runs[-1]
            previous_end = previous_start + len(previous_data)
            if start < previous_end:
                raise ValueError(f"overlapping payload at sequence {start}")
            if start == previous_end:
                previous_data.extend(payload)
                continue
        runs.append((start, bytearray(payload)))
    return [(start, bytes(data)) for start, data in runs]


def records(runs):
    previous_end = None
    for start, data in runs:
        if previous_end is not None:
            yield dict(kind="gap", start=previous_end, end=start)
        previous_end = start + len(data)
        yield dict(kind="data", start=start, end=previous_end, hex=data.hex())


def endpoint(text):
    try:
        host, port = text.split(":")
        port = int(port)
        if not 0 <= port <= 65535:
            raise ValueError
        return str(IPv4Address(host)), port
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected IPv4:port (0-65535)") from error


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    parser.add_argument("source", type=endpoint)
    parser.add_argument("destination", type=endpoint)
    args = parser.parse_args()
    try:
        with args.pcap.open("rb") as file:
            runs = recover(read_segments(file), args.source, args.destination)
        for row in records(runs):
            print(json.dumps(row))
    except (OSError, ValueError, dpkt.UnpackError) as error:
        parser.exit(1, f"{args.pcap}: {error}\n")
