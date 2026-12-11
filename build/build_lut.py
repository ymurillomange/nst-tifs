#!/usr/bin/env python3
"""Build the LUT of NST signatures of Deep (Eq. 3, Sections V-B and VI-A) as a text table.

Usage: python3 build/build_lut.py            (reads data/deep/connections.txt, writes data/deep/lut.txt)
       DEEP=/path/to/connections.txt OUT=/path/to/lut.txt python3 build/build_lut.py

It keeps the same connections as nstlib.data.load_deep(): visits that only opened Chrome background connections
and sites with fewer than MIN_VALID_VISITS valid visits are dropped, background connections are kept and
subsidiaries are merged into their parent organization. The table is streamed twice, so it needs little memory.

One line per signature, most frequent first:
  1 rank  2 signature  3 record_indices  4 record_lengths  5 nst_lengths (most frequent split into tickets)
  6 connections  7 probability (P(sigma) over the connections with tickets)  8 connections_v1_80 (visits 1-80,
  the profiling set of the matching of Section VI-E)  9 server_names  10 sites  11 top_entity  12 top_entity_share
"""
import os
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import config
from nstlib.data import BACKGROUND_SNIS, MIN_VALID_VISITS, PARENT_ORGANIZATION

DEEP = os.environ.get("DEEP", config.DEEP_CONNECTIONS)
OUT = os.environ.get("OUT", os.path.join(os.path.dirname(DEEP), "lut.txt"))
PROFILE_VISITS = 80  # same split as analysis/sec06_lut_matching.py


def rows(path):
    """Yield the columns of every connection of a connection table, skipping the header."""
    with open(path) as f:
        for line in f:
            if not line.startswith("#"):
                yield line.split()


# pass 1: valid visits (at least one non-background connection) and sites with enough of them
own = defaultdict(int)
for p in rows(DEEP):
    key = (int(p[0]), int(p[1]))
    own[key] += p[7] not in BACKGROUND_SNIS
valid_per_site = Counter(s for (s, v), n in own.items() if n > 0)
sites_all = {s for s, v in own}
kept_sites = {s for s in sites_all if valid_per_site[s] >= MIN_VALID_VISITS}
valid = {k for k, n in own.items() if n > 0 and k[0] in kept_sites}
del own

# pass 2: aggregate the connections with tickets of the valid visits per signature
conns, profile = Counter(), Counter()
names, sites = defaultdict(set), defaultdict(set)
splits, entities = defaultdict(Counter), defaultdict(Counter)
fields = {}
for p in rows(DEEP):
    s, v, sig = int(p[0]), int(p[1]), p[12]
    if sig == "NO_NST" or (s, v) not in valid:
        continue
    conns[sig] += 1
    profile[sig] += v <= PROFILE_VISITS
    names[sig].add(p[7])
    sites[sig].add(s)
    splits[sig][p[11]] += 1
    entities[sig][PARENT_ORGANIZATION.get(p[14], p[14])] += 1
    fields.setdefault(sig, (p[9], p[10]))

total = sum(conns.values())
os.makedirs(os.path.dirname(OUT) or ".", exist_ok=True)
with open(OUT, "w") as out:
    out.write("#1rank 2signature 3record_indices 4record_lengths 5nst_lengths 6connections 7probability "
              "8connections_v1_80 9server_names 10sites 11top_entity 12top_entity_share\n")
    for rank, (sig, n) in enumerate(sorted(conns.items(), key=lambda x: (-x[1], x[0])), 1):
        ent, ne = entities[sig].most_common(1)[0]
        out.write(f"{rank} {sig} {fields[sig][0]} {fields[sig][1]} {splits[sig].most_common(1)[0][0]} {n} "
                  f"{n / total:.6g} {profile[sig]} {len(names[sig])} {len(sites[sig])} {ent} {ne / n:.4f}\n")

lengths = {l for sig in conns for l in sig.split("_")[1::2]}
cum, k90 = 0, 0
for k, n in enumerate(sorted(conns.values(), reverse=True), 1):
    cum += n
    if cum >= 0.9 * total:
        k90 = k
        break
print(f"sites kept: {len(kept_sites)} of {len(sites_all)} | valid visits: {len(valid):,} | connections with tickets: {total:,}")
print(f"signatures: {len(conns)} (visits 1-{PROFILE_VISITS}: {sum(1 for x in profile.values() if x)}) | "
      f"record lengths: {len(lengths)} | top signatures for 90% of the connections: {k90}")
print(f"wrote {OUT}")
