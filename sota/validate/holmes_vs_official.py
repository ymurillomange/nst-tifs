#!/usr/bin/env python3
"""Checks that sota/holmes.py gives the same H123 fingerprint as the authors' released code (scapy based).

Usage: python3 sota/validate/holmes_vs_official.py <folder of the released HOLMES code> <pcap> [<pcap> ...]
The released code is imported from its folder (pcap_to_H123.py, FSM_H1.py, ...); it needs scapy and transitions.
"""
import contextlib
import io
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from sota.holmes import h123
from sota.parse import parse

# point sys.path at both our repository root and the reference HOLMES code directory
official_dir, pcaps = sys.argv[1], sys.argv[2:]
sys.path.insert(0, official_dir)
import pcap_to_H123

same = 0
for p in pcaps:
    # Silence noisy debug prints inside the official HOLMES scapy script.
    with contextlib.redirect_stdout(io.StringIO()):
        ref_nums, ref_versions = pcap_to_H123.generate_H123(p)
    # compute H123 using our lightweight dpkt parser and FSM port
    nums, versions = h123(parse(p))
    ok = (ref_nums, ref_versions) == (nums, versions)
    same += ok
    print(f"{'OK  ' if ok else 'DIFF'} {os.path.basename(p)}: official {list(zip(ref_nums, ref_versions))}")
    if not ok:
        print(f"     port     {list(zip(nums, versions))}")
print(f"{same} of {len(pcaps)} captures identical")
