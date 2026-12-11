#!/usr/bin/env python3
"""Extract NST signatures again from saved lab captures, without running the lab.

The captures are the pcapng files written by run_lab.sh (PCAP_DIR), with the TLS secrets embedded, so only
tshark is needed. The output uses the cells of direct_matrix.txt and proxy_matrix.txt.

  python3 lab/parse_pcaps.py data/lab/pcaps
"""
import glob
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "client"))
import chrome


def main():
    """Print one line per capture: name, full-handshake and resumed signatures, cipher suite and key-share group."""
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    root = sys.argv[1]
    files = sorted(glob.glob(os.path.join(root, "**", "*.pcapng"), recursive=True))
    for f in files:
        # the server port is the last part of the file name (<name>_p<port>.pcapng)
        port = int(re.search(r"_p(\d+)\.pcapng$", f).group(1))
        r = chrome.summarize(chrome.parse(f, None, port))
        print(f"{os.path.relpath(f, root):60s} full={r['full']}  resumed={r['resumed']}  {r['cipher']} {r['group']}",
              flush=True)
    print(f"{len(files)} captures")


if __name__ == "__main__":
    main()
