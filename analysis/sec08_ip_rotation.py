#!/usr/bin/env python3
"""Robustness to short-term IP rotation across consecutive visit blocks in Deep (Fig. 10, Section VIII-D).

Trains on block B1 (visits 1-25) and tests on B2-B4 (visits 26-100), writing results/figures/fig_robustness.pdf
and results/sec08_ip_rotation.{txt,csv}.
"""
import os
import sys

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import config, data, drift, plotting
from nstlib.plotting import plt
from nstlib.report import Report

R = Report("sec08_ip_rotation")
# Load unfiltered Deep so each 25-visit block gets filtered independently inside drift.evaluate().
df = data.load_deep(["url", "visit", "dst_ip", "server_name", "signature"], raw=True)
n = df.visit.astype(int)
# split visits 1-100 into four consecutive 25-visit blocks (B1-B4)
blocks = [(f"B{i + 1}", df[(n > 25 * i) & (n <= 25 * (i + 1))]) for i in range(4)]
# train on B1 and evaluate on B2, B3, and B4
res = drift.evaluate(blocks[0][1], blocks[1:])
res.to_csv(config.results_path("sec08_ip_rotation.csv"), index=False)
for r in res.itertuples():
    R(f"{r.test}: NST {100 * r.acc_NST:.1f}% | IP {100 * r.acc_IP:.1f}% | NST + IP {100 * r.acc_NSTIP:.1f}% | "
      f"{r.sites_ip_changed} sites whose IP addresses changed: NST {100 * r.acc_NST_ip_changed:.1f}%, "
      f"IP {100 * r.acc_IP_ip_changed:.1f}%, NST + IP {100 * r.acc_NSTIP_ip_changed:.1f}%")

# plot Figure 10 (grouped bar chart for all sites vs IP-rotated sites)

x = np.arange(len(res))
REPS = [("NST", "black", "NST signatures"), ("IP", "0.6", "IP addresses"), ("NSTIP", "white", "NST + IP")]
bw = 0.27
fig, (a1, a2) = plt.subplots(1, 2, figsize=(plotting.COLUMN_WIDTH, 1.75), sharey=True)
for ax, suffix, title in [(a1, "", "(a) All sites"), (a2, "_ip_changed", "(b) Sites whose IPs changed")]:
    for i, (rep, color, label) in enumerate(REPS):
        ax.bar(x + (i - 1) * bw, 100 * res[f"acc_{rep}{suffix}"], bw, color=color, edgecolor="black", lw=0.3, label=label)
    labels = list(res.test) if suffix == "" else [f"{t} ({k})" for t, k in zip(res.test, res.sites_ip_changed)]
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=6)
    ax.set_title(title, fontsize=7)
    ax.set_ylim(50, 100)
    ax.set_xlabel("Test block", fontsize=6)
    ax.grid(False)
a1.set_ylabel("Accuracy (\\%)")
fig.tight_layout(pad=0.3, rect=(0, 0, 1, 0.9))
h, lab = a1.get_legend_handles_labels()
fig.legend(h, lab, loc="upper center", ncol=3, fontsize=6, frameon=False, bbox_to_anchor=(0.5, 1.0))
plotting.save(fig, "fig_robustness.pdf")
R.save()
