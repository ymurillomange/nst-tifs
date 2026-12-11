#!/usr/bin/env python3
"""Reverse proxy (ECH shared) and passthrough (ECH split) lab measurements (Table IV).

Run from lab/ after direct/start.sh and proxy/start.sh: python3 proxy/measure.py [--json]
"""
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "client"))
sys.path.insert(0, os.path.join(HERE, "..", "direct"))
import chrome
from measure import measure, slug

# Allow Chrome to trust certificates from both proxy/certs and servers/certs (needed in passthrough mode).
chrome.SPKI = ",".join([chrome.spki_list(os.path.join(HERE, "certs")),
                        chrome.spki_list(os.path.join(HERE, "..", "servers", "certs"))])
TENANTS = {}
# load tenant ID -> hostname mappings from tenants.txt
for line in open(os.path.join(HERE, "tenants.txt")):
    if line.strip() and not line.startswith("#"):
        t, name = line.split()[:2]
        TENANTS[t] = name
FACTORS = ["base", "long", "mode", "notk", "zrtt", "data", "dfrd", "gosv", "bssl"]
# tuple layout: (edge label, library, deployment mode, port, supported tenant tags)
EDGES = [
    ("nginx 1.24",          "OpenSSL 3.0", "reverse",     8801, ["base", "long", "mode", "notk", "zrtt"]),
    ("HAProxy 2.8",         "OpenSSL 3.0", "reverse",     8802, ["base", "long", "zrtt"]),
    ("Go reverse proxy",    "Go 1.24",     "reverse",     8803, ["base", "long", "mode", "notk", "data"]),
    ("rustls Acceptor",     "rustls 0.23", "reverse",     8804, ["base", "long", "mode", "notk", "zrtt"]),
    ("OpenSSL edge (C)",    "OpenSSL 3.0", "reverse",     8805, ["base", "long", "mode", "notk", "zrtt", "data", "dfrd"]),
    ("HAProxy passthrough", "backend",     "passthrough", 8810, ["base", "long", "mode", "notk", "zrtt", "gosv", "bssl"]),
]


def main():
    """Measure every edge/tenant pair in EDGES and report how many tenants differ from base."""
    tmp, rows = tempfile.mkdtemp(), []
    for edge, lib, deployment, port, supported in EDGES:
        row = dict(edge=edge, lib=lib, deployment=deployment, port=port, tenants={})
        for t in FACTORS:
            if t not in supported:
                # mark unsupported tenant factors as None in the output matrix
                row["tenants"][t] = None
                continue
            r = measure(port, tmp, TENANTS[t], save_as=f"proxy/{slug(edge)}_{t}")
            row["tenants"][t] = r
            if "--json" not in sys.argv:
                print(f"{edge:20s} {t:5s} {TENANTS[t]:34s} full={r['full']}  resumed={r['resumed']}  {r['cipher']} {r['group']}",
                      flush=True)
        # compare every supported non-base tenant signature against the base tenant
        base = tuple(row["tenants"]["base"]["full"])
        row["different_from_base"] = sum(1 for t, r in row["tenants"].items() if r and t != "base" and tuple(r["full"]) != base)
        row["n_tenants"] = sum(1 for r in row["tenants"].values() if r)
        rows.append(row)
        if "--json" not in sys.argv:
            print(f"   == tenants different from the base tenant: {row['different_from_base']} of {row['n_tenants'] - 1}\n",
                  flush=True)
    if "--json" in sys.argv:
        print(json.dumps(rows, indent=1))
    shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
