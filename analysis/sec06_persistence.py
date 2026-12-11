#!/usr/bin/env python3
"""Persistence of NST signatures and Deep LUT coverage across Wide and Deep (Section VI-E).

Compares modal signatures, IPs, and cipher suites for server names appearing in both campaigns, and saves results to
results/sec06_persistence.{txt,json}.
"""
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import data
from nstlib.report import Report

R = Report("sec06_persistence")
COLS = ["site_id", "visit", "url", "dst_ip", "server_name", "cipher_suite", "signature"]
deep = data.load_deep(COLS)
wide = data.drop_failed_visits(data.load_wide(COLS))
deep_sites = set(data.normalize_url(deep.url))
wide["site_in_deep"] = data.normalize_url(wide.url).isin(deep_sites)
wide["name_in_deep"] = wide.server_name.isin(set(deep.server_name))
td, tw = deep[deep.signature != "NO_NST"], wide[wide.signature != "NO_NST"]


def split(s):
    """Split a signature string into record indices and integer record lengths.

    Args:
        s: Signature string formatted as 'idx1_len1_idx2_len2...'.

    Returns:
        Tuple (indices, lengths) where indices are strings and lengths are ints.
    """
    p = s.split("_")
    return p[0::2], [int(x) for x in p[1::2]]


# Evaluate how well Deep's lookup table generalizes to unseen Wide connections.
lut = set(td.signature)
covered = tw.signature.isin(lut)
unseen_names = tw[~tw.name_in_deep].server_name.nunique()
R(f"Wide: {wide.server_name.nunique():,} server names, {tw.server_name.nunique():,} with tickets, of which "
  f"{unseen_names:,} are not in Deep")
for name, m in [("all the connections with tickets", np.ones(len(tw), bool)), ("sites not in Deep", ~tw.site_in_deep.values),
                ("server names not in Deep", ~tw.name_in_deep.values)]:
    R(f"LUT of Deep ({len(lut)} signatures) on Wide, {name}: {100 * covered[m].mean():.1f}% of {m.sum():,} connections")
new = tw[~covered].signature.value_counts()
R(f"signatures of Wide outside the LUT: {len(new)}, {new.sum()} connections ({100 * new.sum() / len(tw):.1f}%)")
R.value("unseen_server_names_with_tickets", int(unseen_names))
R.value("lut_coverage_pct", 100 * covered.mean())

# compare modal signature, IP, and cipher suite for server names seen in both campaigns
common = sorted(set(td.server_name) & set(tw.server_name))


def modal(d, c):
    """Compute the modal value of column c per server name across shared servers.

    Args:
        d: Connection DataFrame.
        c: Column name to aggregate.

    Returns:
        Pandas Series indexed by server_name with modal values.
    """
    return d[d.server_name.isin(common)].groupby("server_name")[c].agg(data.mode)


sd, sw = modal(td, "signature"), modal(tw, "signature")
ipd, ipw = modal(deep, "dst_ip"), modal(wide, "dst_ip")
csd, csw = modal(td, "cipher_suite"), modal(tw, "cipher_suite")


def change(s):
    """Classify why a server name's modal signature changed between Deep and Wide.

    Args:
        s: Server name present in both Deep and Wide.

    Returns:
        Human-readable category string describing the cause of change (or 'same signature').
    """
    a, b = sd[s], sw[s]
    if a == b:
        return "same signature"
    (ia, la), (ib, lb) = split(a), split(b)
    if s.endswith("googleapis.com"):
        return "Google APIs (cipher suite switch)"
    if ia != ib:
        return "different record indices (library or frontend)"
    # Only attribute +/-16 B shifts to AES block boundaries if the cipher suite actually stayed identical;
    # switching between AES-128-GCM and AES-256-GCM changes OpenSSL ticket size by 16 B on its own.
    if csd[s] == csw[s] and all(abs(x - y) in (0, 16) for x, y in zip(la, lb)):
        return "OpenSSL block boundary only"
    return "different lengths, same indices (configuration)"


c = pd.Series({s: change(s) for s in common})
R(f"server names with tickets in both campaigns: {len(common):,}")
for k, v in c.value_counts().items():
    R(f"   {k:50s} {v:5d} ({100 * v / len(common):.1f}%)")
R(f"modal IP address kept: {100 * (ipd == ipw).mean():.1f}% of these server names")
R.value("same_signature_pct", 100 * (c == "same signature").mean())
R.value("same_ip_pct", 100 * (ipd == ipw).mean())
R.save()
