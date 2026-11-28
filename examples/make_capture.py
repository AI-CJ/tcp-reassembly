"""Write a deterministic three-frame capture without opening a network interface."""
import argparse
from ipaddress import IPv4Address
from pathlib import Path

import dpkt


def write_example(file):
    client = (IPv4Address("192.0.2.1").packed, 49152)
    server = (IPv4Address("192.0.2.2").packed, 8000)
    writer = dpkt.pcap.Writer(file)
    packets = [
        (client, server, 100, 700, b"hello "),
        (server, client, 700, 106, b"ok"),
        (client, server, 106, 702, b"world\x00"),
    ]
    for time, (source, dest, seq, ack, payload) in enumerate(packets, 1):
        tcp = dpkt.tcp.TCP(sport=source[1], dport=dest[1], seq=seq, ack=ack,
                           flags=dpkt.tcp.TH_ACK, data=payload)
        ip = dpkt.ip.IP(src=source[0], dst=dest[0], p=dpkt.ip.IP_PROTO_TCP, data=tcp)
        src_mac = b'\x02' + source[0] + b'\x01'
        dst_mac = b'\x02' + dest[0] + b'\x01'
        writer.writepkt(bytes(dpkt.ethernet.Ethernet(src=src_mac, dst=dst_mac, data=ip)), ts=time)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with args.output.open("xb") as file:
        write_example(file)
