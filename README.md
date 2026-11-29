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
including on SYN packets. It reads one frame at a time.

## Recover one direction

```sh
python reassemble.py sample.pcap 192.0.2.1:49152 192.0.2.2:8000
```

The example produces one data record for [100, 112), with hex payload
`68656c6c6f20776f726c6400`. Each JSON line describes consecutive observed
bytes or an interior gap. Start is inclusive and end is exclusive. Decode each
data record with `bytes.fromhex(record["hex"])`. An empty selection produces
zero records. Captures starting or ending midstream can establish only the
range between the first and last observed payload bytes.

Select one ordered pair of endpoints from a single connection lifetime.
The reader accepts incomplete handshakes. On a SYN carrying data, the first
payload byte is one position after the SYN. Sequence wraparound and spans of
at least half the sequence space are outside the supported subset.

Recovery compares overlapping bytes. Matching copies appear once in the output.
If two copies disagree, the command exits with an error naming the sequence
number where it detected the mismatch. It emits no payload for that direction.

When copies agree, the command reports any overlap as one JSON line on stderr.
In sequence-sorted order, `covered_segments` counts segments already present in
full and `extending_overlaps` counts segments that overlap and add a new tail.
`repeated_bytes` counts extra copies of bytes. These counts describe the
capture and cannot establish why a sender repeated a segment.

Per direction, recovery buffers at most 4 MiB of captured payload and 16,384
nonempty segments, including repeats, then sorts by sequence and merges adjacent bytes. Temporary
output buffers add memory proportional to the captured data. Missing ranges
use two numbers regardless of their size.

## Recover every connection

Run `python reassemble.py sample.pcap` to get one JSON line per direction
with observed payload. Each line contains the sender, receiver, data and gap
records, and overlap counts. Both directions share a connection identifier
made from the two sorted address/port pairs. For the sample, the client sends
`hello world\x00` and the server replies `ok`.

This mode assumes one connection lifetime per pair of endpoints. Split captures
that reuse the same addresses and ports before running it. The 4 MiB and
16,384-segment limits apply across the whole capture in this mode. Empty
payloads do not consume either budget. A conflict stops processing with a
nonzero exit status. Earlier directions may already have been printed.

## Check recovered bytes against Wireshark

With TShark (Wireshark's command-line tool) on your PATH, run
`python -m unittest discover -s tests -p test_tshark.py -v`. The test creates
the three-frame example, follows stream 0 in TShark, and compares both
directions with the known payloads and the Python reassembler. To inspect the
hex bytes yourself, run this against the example created above:

```sh
tshark -n -r sample.pcap -q -z follow,tcp,raw,0
```

The indented hex lines belong to the second endpoint. CI installs TShark for
this check. Local test discovery skips the comparison when TShark is absent.
