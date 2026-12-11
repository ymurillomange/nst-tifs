#!/usr/bin/env python3
"""Build data/deep/connections.txt from the connection list (list_connections_deep.sh) and the logtls files.

Usage: LIST=connections_list.txt LOGTLS=/path/to/logtls OUT=data/deep/connections.txt python3 build/build_deep.py
Each visit has its own logtls_<file_id>.txt, where file_id is the number in its cnx file name (cnx_<file_id>.txt_tcp_).
"""
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import HEADER, Entities, read_nst, row

# read required input paths from environment variables
LIST = os.environ["LIST"]
LOGTLS = os.environ["LOGTLS"]
OUT = os.environ.get("OUT", "data/deep/connections.txt")
entities = Entities()
by_file = defaultdict(list)
# Group connection rows by capture file_id so each logtls file only has to be opened and parsed once.
for line in open(LIST):
    p = line.split()
    if line.startswith("#") or len(p) < 8:
        continue
    by_file[p[3].split("_")[1].split(".")[0]].append(p)
missing = 0
os.makedirs(os.path.dirname(OUT) or ".", exist_ok=True)
with open(OUT, "w") as out:
    # write column header first
    out.write(HEADER)
    for file_id, conns in by_file.items():
        path = os.path.join(LOGTLS, f"logtls_{file_id}.txt")
        if os.path.exists(path):
            # parse NewSessionTicket records for this capture
            with open(path) as f:
                nst = read_nst(f)
        else:
            # record missing logtls file and fall back to NO_NST for its connections
            nst, missing = {}, missing + 1
        for site, visit, url, _, conn, sport, dst, name in conns:
            out.write(row(site, int(visit), url, file_id, conn, sport, dst, name, nst.get(conn), entities))
print(f"done: {OUT} ({sum(map(len, by_file.values())):,} connections, {len(by_file):,} visits, {missing} missing logtls)")
