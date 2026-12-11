#!/usr/bin/env python3
"""Simulated bucket and maximum-length padding of NST records in Deep (Table VII, Section IX).

Rounds every NST record length up to a bucket multiple (32-512 B) or global maximum (Eq. 15), recomputes
conditional entropy and closed-world RF accuracy, and writes results/tables/tab_padding.tex and sec09_padding.{txt,json}.
"""
import math
import os
import sys

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import config, data, models
from nstlib.report import Report

R = Report("sec09_padding")
ja = data.load_deep_ja4s()[["dst_ip", "server_name", "signature", "ja4s"]]
n = len(ja)
code = {c: pd.factorize(ja[c])[0].astype(np.int64) for c in ["dst_ip", "server_name", "ja4s"]}
sig_code, sigs = pd.factorize(ja.signature)  # sigs[i] is the unpadded signature for class i
del ja
L_MAX = max(int(v) for s in sigs if s != "NO_NST" for v in s.split("_")[1::2])


def key(arrs):
    """Combine integer-coded columns into a single joint code for fast contingency counting.

    Args:
        arrs: Sequence of 1D integer-coded arrays of length n.

    Returns:
        1D int64 array uniquely encoding each joint tuple.
    """
    k = np.zeros(n, dtype=np.int64)
    for a in arrs:
        k = pd.factorize(k * (a.max() + 1) + a)[0].astype(np.int64)
    return k


def H(*arrs):
    """Compute joint Shannon entropy H(arrs) in bits.

    Args:
        *arrs: 1D integer-coded arrays to evaluate jointly.

    Returns:
        Entropy in bits as a float.
    """
    _, cnt = np.unique(key(arrs), return_counts=True)
    p = cnt / cnt.sum()
    return float(-(p * np.log2(p)).sum())


def pad(sig, b):
    """Round each record length in sig up to a multiple of b (or L_MAX when b='max').

    Args:
        sig: NST signature string (or 'NO_NST').
        b: Bucket size in bytes, 'max' for global maximum padding, or None for no padding.

    Returns:
        Padded signature string with original record indices preserved.
    """
    if b is None or sig == "NO_NST":
        return sig
    p = sig.split("_")
    return "_".join(x if i % 2 == 0 else str(L_MAX if b == "max" else b * math.ceil(int(x) / b)) for i, x in enumerate(p))


S, IP, J = code["server_name"], code["dst_ip"], code["ja4s"]
HS = H(S)
HS_IP = H(S, IP) - H(IP)
POLICIES = [("No padding", None)] + [(f"{b} B", b) for b in [32, 64, 128, 256, 512]] + [("Maximum", "max")]
R(f"connections={n:,} | H(S)={HS:.2f} | H(S|IP)={HS_IP:.2f} | largest NST record={L_MAX} B")

# Evaluate website fingerprinting on the padded bags using the same 10-tree forest and random split as Table VI.
V = data.load_deep_bags()
y = V.site_id.values
tr, te = train_test_split(np.arange(len(V)), test_size=0.2, stratify=y, random_state=models.SEED)
tokens = V.nst_bag.fillna("").str.split()

rows = []
for name, b in POLICIES:
    padded = [pad(s, b) for s in sigs]
    F = pd.factorize(pd.Series(padded))[0].astype(np.int64)[sig_code]
    # mean extra bytes per connection relative to the unpadded NST record lengths
    extra = np.asarray([0 if s == "NO_NST" else sum(int(v) for v in p.split("_")[1::2]) - sum(int(v) for v in s.split("_")[1::2])
                        for s, p in zip(sigs, padded)], dtype=float)[sig_code].mean()
    # conditional uncertainty H(S | IP, F) after padding
    h_ip = H(S, IP, F) - H(IP, F)
    mapping = {}
    # Memoize padded signature strings across ~160k bags so repeated signatures aren't recomputed every time.
    bags = np.array([" ".join(mapping.setdefault(t, pad(t, b)) for t in l) for l in tokens], dtype=object)
    vec = models.bag_vectorizer(bags[tr])
    acc = models.rf_accuracy(vec.transform(bags[tr]), y[tr], vec.transform(bags[te]), y[te])
    row = dict(policy=name, signatures=len(set(padded)), I_nst=HS + H(F) - H(S, F), I_ja4snst=HS + H(J, F) - H(S, J, F),
               H_S_given_IP_nst=h_ip, reduction_pct=100 * (HS_IP - h_ip) / HS_IP, wf_accuracy=acc, overhead=float(extra))
    rows.append(row)
    R(f"{name:10s} signatures={row['signatures']:4d} I(S;NST)={row['I_nst']:.2f} I(S;JA4S_NST)={row['I_ja4snst']:.2f} | "
      f"H(S|IP,NST)={h_ip:.2f} ({row['reduction_pct']:.1f}%) | WF accuracy={100 * acc:.1f}% | overhead={extra:.1f} B")
for r in rows:
    r["I_S_nst_given_IP"] = HS_IP - r["H_S_given_IP_nst"]
R.values["policies"] = rows

lines = "\n".join(f"{r['policy']:11s} & {r['signatures']} & {HS_IP - r['H_S_given_IP_nst']:.3f} ({r['reduction_pct']:.1f}\\%) & "
                  f"{100 * r['wf_accuracy']:.1f} & "
                  f"{r['overhead']:.1f} \\\\" for r in rows)
TABLE = r"""\begin{table}[!t]
\caption{Simulated Padding of the \nst Records in \ddeep\label{tab:padding}}
\centering
\scriptsize
\setlength{\tabcolsep}{6pt}
\newcommand{\cl}[2]{\begin{tabular}[c]{@{}c@{}}#1\\#2\end{tabular}}
\begin{tabular}{@{}lcccr@{}}
\toprule
Policy & Signatures & $I(S;\text{\nst} \mid \mathrm{IP})$ & \cl{WF}{acc.\ (\%)} & \cl{Overhead}{(B/conn.)} \\
\midrule
""" + lines + r"""
\bottomrule
\end{tabular}
\vspace{2pt}

\raggedright\footnotesize $I(S;\text{\nst} \mid \mathrm{IP}) = H(S \mid \mathrm{IP}) - H(S \mid \mathrm{IP}, \text{\nst})$: bits about the server name leaked by the padded \nst beyond the IP address; in parentheses, relative to $H(S \mid \mathrm{IP}) = """ + f"{HS_IP:.2f}" + r"""$ bits. WF acc.: closed-world accuracy (random split).
\end{table}
"""
os.makedirs(config.TABLES, exist_ok=True)
with open(os.path.join(config.TABLES, "tab_padding.tex"), "w") as f:
    f.write(TABLE)
R(f"table: {os.path.join(config.TABLES, 'tab_padding.tex')}")
R.save()
