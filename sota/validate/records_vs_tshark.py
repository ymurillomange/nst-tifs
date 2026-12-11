#!/usr/bin/env python3
"""Checks the parser of sota/parse.py against tshark on some of your captures: number of packets of the web flows and
multiset of TLS record lengths (tls.record.length) per capture. Differences of a record or two per capture come from
records that tshark does not reassemble (e.g. after a lost segment).

Usage: python3 sota/validate/records_vs_tshark.py <pcap> [<pcap> ...]
"""
import collections
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from sota.parse import parse

for p in sys.argv[1:]:
    # parse trace using our dpkt parser
    tr = parse(p)
    # Ask tshark for its decrypted/reassembled TLS record lengths on ports 80/443.
    out = subprocess.run(["tshark", "-r", p, "-Y", "tls and (tcp.port == 443 or tcp.port == 80)", "-T", "fields", "-e",
                          "tls.record.length", "-E", "occurrence=a", "-E", "aggregator=,"],
                         capture_output=True, text=True).stdout
    # compare record-length multisets and raw packet counts against tshark
    ref = collections.Counter(int(x) for line in out.splitlines() for x in line.split(",") if x.strip())
    mine = collections.Counter(tr.rec_len.tolist())
    n_pkts = subprocess.run(["tshark", "-r", p, "-Y", "tcp.port == 443 or tcp.port == 80 or udp.port == 443 or udp.port == 80"],
                            capture_output=True, text=True).stdout.count("\n")
    print(f"{os.path.basename(p)}: packets {len(tr)} (tshark {n_pkts}) | flows {len(tr.flows)} | TLS records "
          f"{sum(mine.values())} (tshark {sum(ref.values())}), differing {sum(((mine - ref) + (ref - mine)).values())}")
