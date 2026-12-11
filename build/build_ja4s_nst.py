#!/usr/bin/env python3
"""Build data/deep/ja4s_nst.txt: JA4S and JA4S_NST of every connection of Deep (Section VII-A).

JA4S_NST = a_b_c_d, where a_b_c is the JA4S of the ServerHello and d = trunc12(SHA256(NST signature)), or twelve
zeros for a connection without tickets. Connections without a JA4S (not decoded by the ja4 tool) are skipped.
Usage: LIST=connections_list.txt JSON=<ja4s_extract.sh output> LOGTLS=/path/to/logtls OUT=data/deep/ja4s_nst.txt \
       python3 build/build_ja4s_nst.py
"""
import hashlib
import json
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import read_nst

# read input/output directories from environment
LIST = os.environ["LIST"]
JSON = os.environ["JSON"]
LOGTLS = os.environ["LOGTLS"]
OUT = os.environ.get("OUT", "data/deep/ja4s_nst.txt")
by_file = defaultdict(list)
# group connections by capture file_id so JSON and logtls files are loaded once per capture
for line in open(LIST):
    p = line.split()
    if not line.startswith("#") and len(p) >= 8:
        by_file[p[3].split("_")[1].split(".")[0]].append(p)
written = skipped = 0
with open(OUT, "w") as out:
    out.write("#1site_id 2visit 3url 4file_id 5conn_id 6dst_ip 7server_name 8signature 9ja4s 10ja4s_nst\n")
    for file_id, conns in by_file.items():
        # load FoxIO JA4S fingerprints indexed by (client_src_port, SNI)
        ja4s = {}
        path = os.path.join(JSON, f"{file_id}.json")
        if os.path.exists(path):
            for item in json.load(open(path)):
                if item.get("JA4S"):
                    ja4s[(str(item.get("srcport", "")), item.get("domain", ""))] = item["JA4S"]
        # load parsed NST records for this capture
        path = os.path.join(LOGTLS, f"logtls_{file_id}.txt")
        nst = read_nst(open(path)) if os.path.exists(path) else {}
        for site, visit, url, _, conn, sport, dst, name in conns:
            base = ja4s.get((sport, name))
            if not base:
                # skip connections where FoxIO ja4 did not emit a JA4S hash
                skipped += 1
                continue
            recs = nst.get(conn)
            sig = "_".join(f"{k}_{r['length']}" for k, r in sorted(recs.items())) if recs else "NO_NST"
            # Use 12 zeros for ticketless connections, or the 12-hex SHA-256 prefix of the NST signature.
            d = "000000000000" if sig == "NO_NST" else hashlib.sha256(sig.encode()).hexdigest()[:12]
            out.write(f"{site} {int(visit)} {url} {file_id} {conn} {dst} {name} {sig} {base} {base}_{d}\n")
            written += 1
print(f"done: {OUT} ({written:,} connections; {skipped:,} without JA4S)")
