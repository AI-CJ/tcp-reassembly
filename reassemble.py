"""Recover observed byte ranges for one TCP direction in a saved capture."""
import argparse
import json
import operator
import sys
from ipaddress import IPv4Address
from pathlib import Path

import dpkt

from capture import read_segments


MAX_PAYLOAD = 4 * 1024 * 1024
MAX_SEGMENTS = 16384


def recover(segments, source, destination):
    """Return contiguous (sequence, bytes) runs, leaving interior holes separate."""
    runs, _ = recover_with_diagnostics(segments, source, destination)
    return runs


def recover_with_diagnostics(segments, source, destination):
    """Return recovered runs and counts of matching overlap in sequence order."""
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
    stats = dict(covered_segments=0, extending_overlaps=0, repeated_bytes=0)
    runs = []
    for start, payload in pieces:
        end = start + len(payload)
        if end - pieces[0][0] >= 2**31:
            raise ValueError("ambiguous sequence span")
        if runs:
            previous_start, previous_data = runs[-1]
            previous_end = previous_start + len(previous_data)
            if start <= previous_end:
                shared = min(previous_end - start, len(payload))
                offset = start - previous_start
                for i in range(shared):
                    if previous_data[offset + i] != payload[i]:
                        raise ValueError(f"conflicting payload at sequence {start + i}")
                if shared:
                    stats["repeated_bytes"] += shared
                    if shared == len(payload):
                        stats["covered_segments"] += 1
                    else:
                        stats["extending_overlaps"] += 1
                previous_data.extend(payload[shared:])
                continue
        runs.append((start, bytearray(payload)))
    return [(start, bytes(data)) for start, data in runs], stats


def records(runs):
    previous_end = None
    for start, data in runs:
        if previous_end is not None:
            yield dict(kind="gap", start=previous_end, end=start)
        previous_end = start + len(data)
        yield dict(kind="data", start=start, end=previous_end, hex=data.hex())


def recover_connections(segments):
    """Group observed payload by connection and sender before merging byte ranges."""
    directions = {}
    count = total = 0
    for segment in segments:
        if not segment.payload:
            continue
        count += 1
        total += len(segment.payload)
        if count > MAX_SEGMENTS or total > MAX_PAYLOAD:
            raise ValueError("capture exceeds payload or segment limit")
        key = (segment.source, segment.destination)
        directions.setdefault(key, []).append(segment)

    for (source, destination), group in directions.items():
        try:
            runs, stats = recover_with_diagnostics(group, source, destination)
        except ValueError as error:
            raise ValueError(f"{source} -> {destination}: {error}") from error
        yield dict(connection=sorted((source, destination)), source=source,
                   destination=destination, records=list(records(runs)), diagnostics=stats)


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
    parser.add_argument("source", type=endpoint, nargs="?")
    parser.add_argument("destination", type=endpoint, nargs="?")
    args = parser.parse_args()
    if (args.source is None) != (args.destination is None):
        parser.error("provide both endpoints or omit both to recover all directions")
    try:
        with args.pcap.open("rb") as file:
            segments = read_segments(file)
            if args.source is None:
                for direction in recover_connections(segments):
                    print(json.dumps(direction))
                sys.exit(0)
            runs, stats = recover_with_diagnostics(segments, args.source, args.destination)
        if stats["repeated_bytes"]:
            print(json.dumps(stats), file=sys.stderr)
        for row in records(runs):
            print(json.dumps(row))
    except (OSError, ValueError, dpkt.UnpackError) as error:
        parser.exit(1, f"{args.pcap}: {error}\n")
