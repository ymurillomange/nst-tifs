#!/usr/bin/env python3
"""Direct lab scenario (Table III): measure all TLS stacks and session modes with Chrome.

Modes: S stateless tickets, F stateful tickets, N no tickets, Z 0-RTT on top of default mode.
Run from lab/ after direct/start.sh: python3 direct/measure.py [--json]
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "client"))
import chrome

CHROME = chrome.default_chrome()
# if set (run_lab.sh does), every capture is kept here as pcapng with its TLS secrets embedded
PCAP_DIR = os.environ.get("PCAP_DIR")
SERVER_NAME = "site-x.local"  # 12 characters
MODES = ["S", "F", "N", "Z"]
# (library, server, default mode, {mode: port})
STACKS = [
    ("OpenSSL 3.0", "nginx 1.24",      "S", {"S": 8601, "F": 8602, "N": 8603, "Z": 8604}),
    ("OpenSSL 3.0", "Apache 2.4",      "S", {"S": 8611, "F": 8612, "N": 8613}),
    ("OpenSSL 3.0", "HAProxy 2.8",     "S", {"S": 8621, "F": 8622, "N": 8623, "Z": 8624}),
    ("OpenSSL 3.0", "lighttpd 1.4",    "S", {"S": 8631, "F": 8632}),
    ("OpenSSL 3.5", "Node.js 22",      "S", {"S": 8641, "F": 8642}),
    ("Go 1.24",     "net/http",        "S", {"S": 8651, "F": 8652, "N": 8653}),
    ("s2n-tls",     "s2nd",            "S", {"S": 8661, "N": 8663, "Z": 8664}),
    ("GnuTLS 3.8",  "gnutls-serv",     "S", {"S": 8671, "N": 8673, "Z": 8674}),
    ("wolfSSL 5.9", "examples/server", "S", {"S": 8681, "N": 8683, "Z": 8684}),
    ("Mbed TLS 3.6", "ssl_server2",    "S", {"S": 8691, "N": 8693, "Z": 8694}),
    ("Java 21 JSSE", "SSLServerSocket", "S", {"S": 8701, "F": 8702, "N": 8703}),
    ("rustls 0.23", "Rust server",     "F", {"F": 8711, "S": 8712, "N": 8713, "Z": 8714}),
    ("BoringSSL",   "Rust server (boring 4.22)", "S", {"S": 8721, "N": 8723, "Z": 8724}),
]


def slug(text):
    """Turn a library or server label into a file-name fragment, e.g. 'nginx 1.24' -> 'nginx-1.24'."""
    return re.sub(r"[^A-Za-z0-9.+]+", "-", text).strip("-")


def measure(port, tmp, server_name=None, save_as=None):
    """Capture loopback traffic during two Chrome visits to port and return full/resumed NST signatures.

    Args:
        port: Loopback TCP port of the target server.
        tmp: Temporary directory for storing pcap and keylog files.
        server_name: Optional TLS SNI hostname (defaults to SERVER_NAME).
        save_as: Optional capture name; with PCAP_DIR set, the capture is kept as PCAP_DIR/<save_as>_p<port>.pcapng.

    Returns:
        Dictionary with sorted unique full/resumed signatures, cipher suite, key-share group, and connection count.
    """
    server_name = server_name or SERVER_NAME
    pcap, keylog = os.path.join(tmp, f"{port}.pcap"), os.path.join(tmp, f"{port}.keys")
    # Chrome appends to the key log, so start each measurement with a fresh one (ports are reused across tenants)
    for f in (pcap, keylog):
        if os.path.exists(f):
            os.remove(f)
    # Start tcpdump slightly ahead of Chrome so we don't miss the opening ClientHello on loopback.
    td = subprocess.Popen(["tcpdump", "-i", "lo", "-U", "-w", pcap, f"tcp port {port}"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.8)  # allow tcpdump to start capturing before Chrome connects
    chrome.visit(CHROME, f"https://{server_name}:{port}/", server_name, keylog, 40)
    time.sleep(0.8)  # allow buffered packets to flush before stopping tcpdump
    td.terminate()
    td.wait()
    # parse the decrypted capture if Chrome wrote a key log
    conns = chrome.parse(pcap, keylog, port) if os.path.exists(keylog) else []
    if PCAP_DIR and save_as and os.path.exists(keylog):
        chrome.save_capture(pcap, keylog, os.path.join(PCAP_DIR, f"{save_as}_p{port}.pcapng"))
    return chrome.summarize(conns)


def main():
    """Measure all direct-scenario stack/mode combinations and print the matrix (or JSON)."""
    tmp, rows = tempfile.mkdtemp(), []
    for lib, server, default, ports in STACKS:
        row = dict(lib=lib, server=server, default=default, modes={})
        for m in MODES:
            if m not in ports:
                row["modes"][m] = None
                continue
            r = measure(ports[m], tmp, save_as=f"direct/{slug(lib)}_{slug(server)}_{m}")
            r["port"] = ports[m]
            row["modes"][m] = r
            if "--json" not in sys.argv:
                print(f"{lib:13s} {server:15s} {m}{'*' if m == default else ' '} {ports[m]}  full={r['full']}  "
                      f"resumed={r['resumed']}  {r['cipher']} {r['group']}", flush=True)
        rows.append(row)
    if "--json" in sys.argv:
        print(json.dumps(rows, indent=1))
    # clean up temporary pcap and keylog files
    shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
