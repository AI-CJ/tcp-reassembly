# TCP stream reassembly

The first component reads TCP segments from a saved capture in file order.
It exposes the source and destination address and port, raw sequence number,
flags and payload bytes. The command prints one summary per TCP segment.

## Run the example

With Python 3.12, use a fresh virtual environment and run:

```sh
python -m pip install -r requirements.txt
python examples/make_capture.py sample.pcap
python capture.py sample.pcap
python -m unittest discover -s tests -v
```

The example generator writes a new file from synthetic packets. The client
sends six bytes at sequence 100, the server sends two at 700, and the client
sends six more at 106. The last payload contains a zero byte.

## Capture scope

Use classic Ethernet PCAP with untagged IPv4 TCP. The reader skips other
EtherTypes and non-TCP IPv4 traffic. It rejects fragmented TCP datagrams,
truncated IPv4 datagrams and records over 65,535 bytes. Checksum validation,
PCAPNG, VLAN decoding and IPv6 are outside this reader's scope.

Direction is preserved because each sender has its own sequence space. Captures
can begin midstream. The reader exposes sequence numbers exactly as recorded,
including on SYN packets. It reads one frame at a time. Ordering payload bytes,
tracking gaps, and resolving overlaps belong to the subsequent reassembly stage.
