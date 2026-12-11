#!/usr/bin/env python3
"""Mutual information and conditional entropy of JA4S, NST signatures, and JA4S_NST (Fig. 5, Section VII-B).

Evaluates H(F), I(S;F), AMI, and H(S|IP,F) over Deep connections with JA4S decoded, and writes
results/figures/fig_information.pdf and results/sec07_information.{txt,json}.
"""
import os
import sys

import numpy as np
import pandas as pd
from sklearn.metrics import adjusted_mutual_info_score

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import data, plotting
from nstlib.plotting import plt
from nstlib.report import Report

R = Report("sec07_information")
# Load JA4S-annotated Deep connections and factorize strings to int64 codes so groupby/bincount stays fast.
ja = data.load_deep_ja4s()[["dst_ip", "server_name", "signature", "ja4s", "ja4s_nst"]]
sig = ja.signature
# split signatures into record-index sequences and record-length sequences
indices = sig.map(lambda s: "NO_NST" if s == "NO_NST" else "_".join(s.split("_")[0::2]))
lengths = sig.map(lambda s: "NO_NST" if s == "NO_NST" else "_".join(s.split("_")[1::2]))
code = {c: pd.factorize(ja[c])[0].astype(np.int64) for c in ja.columns}  # integer codes over ~4M rows
code["index"] = pd.factorize(indices)[0].astype(np.int64)
code["length"] = pd.factorize(lengths)[0].astype(np.int64)
distinct = {"JA4S": ja.ja4s.nunique(), "index": indices.nunique(), "length": lengths.nunique(),
            "NST": sig.nunique(), "JA4S_NST": ja.ja4s_nst.nunique()}
top_share = {"JA4S": ja.ja4s.value_counts(normalize=True).iloc[0], "JA4S_NST": ja.ja4s_nst.value_counts(normalize=True).iloc[0]}
n = len(ja)


def key(cols):
    """Combine multiple integer-coded columns into a single joint integer code.

    Args:
        cols: Column keys present in the global code dict.

    Returns:
        1D int64 NumPy array uniquely identifying each joint combination.
    """
    k = np.zeros(n, dtype=np.int64)
    for c in cols:
        k = pd.factorize(k * (code[c].max() + 1) + code[c])[0].astype(np.int64)
    return k


def H(*cols):
    """Compute joint Shannon entropy H(cols) in bits.

    Args:
        *cols: Column keys to evaluate jointly.

    Returns:
        Entropy in bits as a float.
    """
    _, cnt = np.unique(key(cols), return_counts=True)
    p = cnt / cnt.sum()
    return float(-(p * np.log2(p)).sum())


FINGERPRINTS = [("JA4S", ["ja4s"]), ("index", ["index"]), ("length", ["length"]), ("NST", ["signature"]),
                ("JA4S_NST", ["ja4s", "signature"])]
HS = H("server_name")
# conditional entropy H(S | IP) = H(S, IP) - H(IP)
HS_IP = H("server_name", "dst_ip") - H("dst_ip")
res = dict(connections=n, H_S=HS, H_S_given_IP=HS_IP, fingerprints={})
R(f"connections={n:,} | H(S)={HS:.2f} bits | H(S|IP)={HS_IP:.2f} bits")
for name, cols in FINGERPRINTS:
    hf = H(*cols)
    # Mutual information I(S; F) = H(S) + H(F) - H(S, F).
    i = HS + hf - H("server_name", *cols)
    # conditional entropy given both IP and fingerprint F
    h_ip = H("server_name", "dst_ip", *cols) - H("dst_ip", *cols)
    ami = float(adjusted_mutual_info_score(code["server_name"], key(cols)))
    res["fingerprints"][name] = dict(distinct=int(distinct[name]), H_F=hf, I_S_F=i, H_S_given_F=HS - i, AMI=ami,
                                     H_S_given_IP_F=h_ip)
    R(f"{name:9s} distinct={distinct[name]:4d} H(F)={hf:.2f} I(S;F)={i:.2f} H(S|F)={HS - i:.2f} AMI={ami:.2f} | "
      f"H(S|IP,F)={h_ip:.2f} (reduction over the IP alone: {100 * (HS_IP - h_ip) / HS_IP:.1f}%)")
R(f"most frequent fingerprint: JA4S {100 * top_share['JA4S']:.1f}% of the connections | JA4S_NST {100 * top_share['JA4S_NST']:.1f}%")
# evaluate mutual information when the target identity is the (IP, server_name) pair
code["server"] = key(["dst_ip", "server_name"])
HSV = H("server")
R(f"server = (IP, server name): {ja.groupby(['dst_ip', 'server_name']).ngroups:,} servers, H={HSV:.2f} bits | "
  + " | ".join(f"I({name})={HSV + H(*cols) - H('server', *cols):.2f}" for name, cols in FINGERPRINTS if name in ("JA4S", "JA4S_NST")))
R.values.update(res)

# plot Figure 5 (information about server name and remaining uncertainty given IP)
plt.rcParams.update({"font.size": 7, "axes.labelsize": 7, "axes.titlesize": 7, "xtick.labelsize": 6,
                     "ytick.labelsize": 6, "legend.fontsize": 6, "axes.grid": False})
order = ["JA4S", "index", "length", "NST", "JA4S_NST"]
label = {"JA4S": "JA4S", "index": "Index", "length": "Length", "NST": "NST", "JA4S_NST": "JA4S$_\\mathrm{NST}$"}
fp = res["fingerprints"]
x = np.arange(len(order))
bw = 0.38
fig, (a1, a2) = plt.subplots(1, 2, figsize=(plotting.COLUMN_WIDTH, 1.75), gridspec_kw={"width_ratios": [1.35, 1]})
mi = [fp[k]["I_S_F"] for k in order]
a1.bar(x - bw / 2, [fp[k]["H_F"] for k in order], bw, color="0.75", edgecolor="black", lw=0.4, label="$H(F)$")
a1.bar(x + bw / 2, mi, bw, color="0.25", edgecolor="black", lw=0.4, label="$I(S;F)$")
a1.axhline(HS, ls="--", color="black", lw=0.7)
a1.text(x[0] - 0.45, HS - 0.2, f"$H(S)={HS:.2f}$", ha="left", va="top", fontsize=6)
for xi, v in zip(x, mi):
    a1.text(xi + bw / 2, v + 0.15, f"{v:.2f}", ha="center", va="bottom", fontsize=5)
a1.set_xticks(x)
a1.set_xticklabels([f"{label[k]}\n({fp[k]['distinct']})" for k in order])
a1.set_ylim(0, 10.5)
a1.set_ylabel("Bits")
a1b = a1.twinx()
a1b.plot(x, [fp[k]["AMI"] for k in order], ls="none", marker="D", ms=3.2, mfc="white", mec="black", mew=0.7, label="AMI")
for xi, k in zip(x, order):
    a1b.text(xi + 0.13, fp[k]["AMI"], f"{fp[k]['AMI']:.2f}", ha="left", va="center", fontsize=5)
a1b.set_ylim(0, 1.05)
a1b.set_ylabel("AMI")
h1, l1 = a1.get_legend_handles_labels()
h2, l2 = a1b.get_legend_handles_labels()
a1.legend(h1 + h2, l1 + l2, loc="upper center", frameon=False, bbox_to_anchor=(0.5, 0.80), ncol=3,
          handlelength=1.0, columnspacing=0.8, handletextpad=0.3)
a1.set_title("(a) Information about the server name", fontsize=7)
a1.tick_params(axis="x", length=0)
order_b = ["IP", "JA4S", "index", "length", "JA4S_NST"]
v = [HS_IP] + [fp[k]["H_S_given_IP_F"] for k in order_b[1:]]
xb = np.arange(len(order_b))
a2.bar(xb, v, 0.6, color=["0.75"] + ["0.25"] * 4, edgecolor="black", lw=0.4)
for xi, vi in zip(xb, v):
    d = (v[0] - vi) / v[0] * 100
    red = "" if xi == 0 else (f"\n$-${d:.1f}\\%" if d < 10 else f"\n$-${d:.0f}\\%")
    a2.text(xi, vi + 0.03, f"{vi:.2f}{red}", ha="center", va="bottom", fontsize=5)
a2.set_xticks(xb)
a2.set_xticklabels(["IP"] + ["+" + label[k] for k in order_b[1:]], rotation=35, ha="right")
a2.set_ylim(0, 1.6)
a2.set_ylabel("$H(S \\mid \\mathrm{IP}, F)$ (bits)", labelpad=1)
a2.set_title("(b) Uncertainty given the IP", fontsize=7)
a2.tick_params(axis="x", length=0)
fig.tight_layout(pad=0.3, w_pad=1.6)
plotting.save(fig, "fig_information.pdf")
R.save()
