#!/usr/bin/env python3
"""Signature determinism and NST record padding check in Deep (Section VI-E).

Quantifies ticket issuance rates, modal share delta(s) (Eq. 7), causes of multi-signature server names, and
padding residue against Eq. 6. Writes results/sec06_stability.{txt,json}.
"""
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import data
from nstlib.report import Report

R = Report("sec06_stability")
df = data.load_deep(["dst_ip", "server_name", "signature", "record_lengths", "nst_lengths", "entity"])
t = df[df.signature != "NO_NST"]

# compute per-server ticket issuance frequency (always / sometimes / never)
issues = df.groupby("server_name").signature.agg(lambda s: (s != "NO_NST").mean())
R(f"server names that issue tickets: always {100 * (issues == 1).mean():.1f}% | sometimes "
  f"{100 * ((issues > 0) & (issues < 1)).mean():.1f}% | never {100 * (issues == 0).mean():.1f}%")

# compute modal share delta(s) per server name (Eq. 7)
delta = t.groupby("server_name").signature.agg(lambda s: s.value_counts().iloc[0] / len(s))
n = t.groupby("server_name").size()
R(f"delta(s) = 1: {100 * (delta == 1).mean():.1f}% of the server names | delta(s) >= 0.95: {100 * (delta >= 0.95).mean():.1f}% | "
  f"connections with the modal signature of their server name: {100 * (delta * n).sum() / n.sum():.1f}%")
R.value("single_signature_pct", 100 * (delta == 1).mean())


# classify causes of multiple signatures per server name
def block_boundary(sigs):
    """Check whether all signatures sit at record 7 with two lengths differing by 16 bytes.

    Args:
        sigs: Set of signature strings for one server name.

    Returns:
        True if the variation matches OpenSSL 16-byte block-boundary jitter.
    """
    lengths = set()
    for s in sigs:
        p = s.split("_")
        if len(p) in (2, 4) and p[0] == "7":
            lengths |= {int(x) for x in p[1::2]}
    return len(lengths) == 2 and max(lengths) - min(lengths) == 16 and all(x.split("_")[0] == "7" for x in sigs)


modal = t.groupby("server_name").signature.agg(data.mode)
several = t.groupby("server_name").signature.agg(lambda s: set(s.unique()))
several = several[several.map(len) > 1]


def first_index(s):
    """Extract the first NST record index from a signature string.

    Args:
        s: Signature string.

    Returns:
        Integer record index of the first NST record.
    """
    return int(s.split("_")[0])


def first_length(s):
    """Extract the first NST record length token from a signature string.

    Args:
        s: Signature string.

    Returns:
        String length of the first NST record.
    """
    return s.split("_")[1]


cause = {}
for name, sigs in several.items():
    m = modal[name]
    others = sigs - {m}
    if block_boundary(sigs):
        cause[name] = "OpenSSL block boundary"
    # Resumed TLS 1.3 handshakes skip Certificate and CertificateVerify, so NST records shift 2 indices earlier.
    elif all(first_index(x) == first_index(m) - 2 and first_length(x) == first_length(m) for x in others):
        cause[name] = "resumed variant only"
    else:
        x = t[t.server_name == name]
        per_ip = x.groupby("dst_ip").signature.nunique()
        cause[name] = ("one signature per address (several frontends)" if x.dst_ip.nunique() > 1 and (per_ip == 1).all()
                       else "other")
R(f"server names with more than one signature: {len(several):,} | "
  + " | ".join(f"{k}: {v}" for k, v in pd.Series(cause).value_counts().items()))

# check for NST record padding against Eq. 6: each TLS 1.3 record adds 22 B overhead
# (5 B header + 1 B inner content type + 16 B AEAD tag) plus 4 B handshake header per ticket
lengths = t.record_lengths.str.split("_").apply(lambda l: [int(x) for x in l])
nst = t.nst_lengths.str.split("_").apply(lambda l: [int(x) for x in l])
residue = lengths.apply(sum) - 22 * lengths.str.len() - nst.apply(lambda l: sum(x + 4 for x in l))
padded = t[residue != 0]
R(f"record length equal to the prediction of Eq. 6 without padding: {100 * (residue == 0).mean():.2f}% of the connections with tickets")
R(f"padded connections: {len(padded):,} to {padded.server_name.nunique()} server names of "
  f"{padded.entity.value_counts().to_dict()}")
R.value("no_padding_pct", 100 * (residue == 0).mean())
R.save()
