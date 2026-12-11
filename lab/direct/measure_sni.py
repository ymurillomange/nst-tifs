#!/usr/bin/env python3
"""Direct lab scenario: does the NST length depend on the server name? (factor (4), Section VI-B)

Visits every stack in stateless mode (S) with a short and a long SNI and prints both full-handshake signatures.
A stack that stores the server name in its tickets gives different signatures for the two names.
Run from lab/ after direct/start.sh: python3 direct/measure_sni.py
"""
import os
import shutil
import tempfile

from measure import STACKS, measure, slug

NAMES = ["x.local", "a-much-longer-server-name-for-the-sni-test.local"]  # 7 and 48 characters


def main():
    """Measure each stack's stateless mode with both server names and print the signatures side by side."""
    tmp = tempfile.mkdtemp()
    print(f"server names: {NAMES[0]} ({len(NAMES[0])} chars), {NAMES[1]} ({len(NAMES[1])} chars)")
    for lib, server, _, ports in STACKS:
        sigs = [measure(ports["S"], tmp, name, save_as=f"sni/{slug(lib)}_{slug(server)}_S_{size}")["full"]
                for name, size in zip(NAMES, ["short", "long"])]
        verdict = "depends on the name" if sigs[0] != sigs[1] else "independent of the name"
        print(f"{lib:13s} {server:26s} S  short={sigs[0]}  long={sigs[1]}  {verdict}", flush=True)
    shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
