#!/usr/bin/env python3
"""Build data/wide/connections.txt from the connection list (list_connections_wide.sh) and the single logtls file.

Usage: LIST=connections_list_wide.txt LOGTLS_ALL=/path/to/logtls_all.txt OUT=data/wide/connections.txt python3 build/build_wide.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import HEADER, Entities, read_nst, row

# read paths to the Wide connection list and monolithic logtls file
LIST = os.environ["LIST"]
LOGTLS_ALL = os.environ["LOGTLS_ALL"]
OUT = os.environ.get("OUT", "data/wide/connections.txt")
entities = Entities()
# load all h2 + TLS 1.3 connection entries produced by list_connections_wide.sh
conns = [p for p in (l.split() for l in open(LIST) if not l.startswith("#")) if len(p) >= 8]
# pre-filter logtls lines to new_session_ticket events belonging to known conn_ids
with open(LOGTLS_ALL) as f:
    nst = read_nst((l for l in f if "new_session_ticket" in l), keep={p[4] for p in conns})
os.makedirs(os.path.dirname(OUT) or ".", exist_ok=True)
with open(OUT, "w") as out:
    # write column header then format each connection row with entity info
    out.write(HEADER)
    for site, visit, url, cnx_file, conn, sport, dst, name in conns:
        out.write(row(site, int(visit), url, cnx_file.split("_")[1].split(".")[0], conn, sport, dst, name, nst.get(conn), entities))
print(f"done: {OUT} ({len(conns):,} connections, {sum(c[4] in nst for c in conns):,} with NST)")
