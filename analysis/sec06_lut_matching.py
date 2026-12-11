#!/usr/bin/env python3
"""Evaluate LUT signature matching without session keys (Eqs. 3 and 4, Section VI-E).

Profiles a signature LUT from visits 1-80 of Deep and matches raw server-to-client record lengths in visits 81-100.
Requires Deep dissector logs via NST_LOGTLS=/path/to/deep/logtls; writes results/sec06_lut_matching.{txt,json}.
"""
import os
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import data
from nstlib.report import Report

LOGTLS = os.environ.get("NST_LOGTLS")
if not LOGTLS or not os.path.isdir(LOGTLS):
    sys.exit("Set NST_LOGTLS to the folder with the dissector logs of Deep (logtls_<file_id>.txt)")
PROFILE_VISITS = 80
ONLY = set(filter(None, os.environ.get("FILE_IDS", "").split(",")))  # optional subset of captures for quick runs
R = Report("sec06_lut_matching")


def pairs(sig):
    """Parse an NST signature string into (record_index, record_length) integer pairs.

    Args:
        sig: Signature string formatted as 'idx1_len1_idx2_len2...'.

    Returns:
        List of (index, length) integer tuples.
    """
    p = sig.split("_")
    return [(int(p[i]), int(p[i + 1])) for i in range(0, len(p), 2)]


# Build the LUT from the first PROFILE_VISITS visits and test on all remaining visits.
df = data.load_deep(["visit", "file_id", "conn_id", "signature"])
df["visit"] = df.visit.astype(int)
profile = df[df.visit <= PROFILE_VISITS]
test = df[df.visit > PROFILE_VISITS] if not ONLY else df[df.file_id.isin(ONLY)]
freq = Counter(profile.signature[profile.signature != "NO_NST"])
N = max(k for s in freq for k, _ in pairs(s))
LUT = [(s, pairs(s), freq[s]) for s in freq]
R(f"LUT: {len(LUT)} signatures from {len(profile):,} profiling connections | test: {len(test):,} connections | N = {N}")


def match(observed):
    """Pick the most frequent LUT signature matching all observed server-to-client record sizes.

    Args:
        observed: Mapping {record_index: wire_length} for one connection.

    Returns:
        Best matching signature string, or 'NO_NST' if no LUT entry matches.
    """
    best, best_f = "NO_NST", -1
    for s, pp, f in LUT:
        if f > best_f and all(observed.get(k) == l for k, l in pp):
            best, best_f = s, f
    return best


tp = fp = fn = exact = total = fp_no_ticket = no_ticket = missing = 0
for fid, g in test.groupby("file_id"):
    path = os.path.join(LOGTLS, f"logtls_{fid}.txt")
    if not os.path.exists(path):
        missing += 1
        continue
    # collect observed server-to-client record lengths up to max LUT index N
    records = defaultdict(dict)  # conn_id -> {record index: wire length}
    with open(path) as f:
        for line in f:
            if line.startswith("#"):
                continue
            p = line.split()
            # Dissector log columns: 2=conn_id, 3=direction (0 means server->client), 8=wire length, 9=record index
            if len(p) >= 12 and p[3] == "0" and p[9].isdigit() and int(p[9]) <= N:
                # keep the first entry per index if a record carries multiple coalesced messages
                records[p[2]].setdefault(int(p[9]), int(p[8]))
    for r in g.itertuples():
        truth = set() if r.signature == "NO_NST" else set(pairs(r.signature))
        est = match(records.get(str(r.conn_id), {}))
        pred = set() if est == "NO_NST" else set(pairs(est))
        tp += len(pred & truth)
        fp += len(pred - truth)
        fn += len(truth - pred)
        total += 1
        exact += est == r.signature
        if r.signature == "NO_NST":
            no_ticket += 1
            fp_no_ticket += est != "NO_NST"

R(f"connections evaluated: {total:,} (missing logs: {missing})")
R(f"NST records: precision {100 * tp / max(1, tp + fp):.2f}% | recall {100 * tp / max(1, tp + fn):.2f}%")
R(f"exact signature: {100 * exact / max(1, total):.2f}% of the connections | connections without tickets that get a "
  f"signature: {100 * fp_no_ticket / max(1, no_ticket):.2f}% of {no_ticket:,}")
R.value("precision", tp / max(1, tp + fp))
R.value("recall", tp / max(1, tp + fn))
R.value("exact_signature", exact / max(1, total))
R.value("false_positive_no_ticket", fp_no_ticket / max(1, no_ticket))
R.save()
