#!/usr/bin/env python3
"""Concept drift over the Longitudinal campaign (Fig. 11, Section VIII-D).

Trains a single RF on day 1 and evaluates on each subsequent day without retraining. If results/sota_drift.csv
exists, overlays the SOTA curves on the exact same visit set (via results/drift_visits.txt).
Outputs: results/figures/fig_drift.pdf, results/sec08_drift.{txt,csv}.
"""
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import config, data, drift, plotting
from nstlib.plotting import plt
from nstlib.report import Report

R = Report("sec08_drift")
COLS = ["url", "visit", "file_id", "dst_ip", "server_name", "signature"]
days = data.long_days()
R(f"excluded sites: {sorted(data.long_excluded_sites())}")
common = config.results_path(config.DRIFT_VISITS)
keep = set(open(common).read().split()) if os.path.exists(common) else None


def load(f):
    """Load one Longitudinal day, restricting to drift_visits.txt when present to match SOTA evaluation.

    Args:
        f: Path to a daily Longitudinal connection file.

    Returns:
        DataFrame of connections for that day.
    """
    c = data.load_long(f, COLS)
    if keep is not None:
        covered = c.file_id.isin(keep)
        if covered.any():
            c = c[covered]
        else:
            R(f"WARNING: {os.path.basename(f)} is not in {config.DRIFT_VISITS} (run sota/run_drift.py): all its visits are used")
    return c


if keep is not None:
    R(f"visits restricted to the {len(keep):,} of {config.DRIFT_VISITS} (same visits as the state-of-the-art attacks)")
# train once on day 1 (days[0]) and test on all subsequent days
res = drift.evaluate(load(days[0][0]), [(os.path.basename(f), load(f)) for f, _ in days[1:]])
res["day"] = [(d - days[0][1]).days for _, d in days[1:]]
res["date"] = [str(d.date()) for _, d in days[1:]]
res.to_csv(config.results_path("sec08_drift.csv"), index=False)
R(f"training day: {days[0][1].date()} ({os.path.basename(days[0][0])})")
for r in res.itertuples():
    R(f"day {r.day:2d} ({r.date}, {r.sites} sites): NST {100 * r.acc_NST:.1f}% | IP {100 * r.acc_IP:.1f}% | "
      f"NST + IP {100 * r.acc_NSTIP:.1f}% | {r.sites_ip_changed} sites whose IP addresses changed: NST "
      f"{100 * r.acc_NST_ip_changed:.1f}%, IP {100 * r.acc_IP_ip_changed:.1f}%, NST + IP {100 * r.acc_NSTIP_ip_changed:.1f}%")
# exclude partial days from interrupted crawls when computing ranges and plotting curves
MIN_SITES = 0.9
full = res[res.sites >= MIN_SITES * res.sites.max()]
R(f"complete days (at least {100 * MIN_SITES:.0f}% of the {res.sites.max()} sites): {len(full)} of {len(res)}; left out: "
  + (", ".join(f"day {r.day} ({r.sites} sites)" for r in res[~res.index.isin(full.index)].itertuples()) or "none"))


def rng(d, c):
    """Format min-max percentage range for accuracy column c in DataFrame d.

    Args:
        d: Results DataFrame.
        c: Accuracy column name (in [0, 1]).

    Returns:
        Formatted 'min-max%' string.
    """
    return f"{100 * d[c].min():.1f}-{100 * d[c].max():.1f}%"


R(f"range over the complete days: NST {rng(full, 'acc_NST')} ({rng(full, 'acc_NST_ip_changed')} for the sites whose IP "
  f"addresses changed), IP {rng(full, 'acc_IP')} ({rng(full, 'acc_IP_ip_changed')}), NST + IP {rng(full, 'acc_NSTIP')} "
  f"({rng(full, 'acc_NSTIP_ip_changed')}) | last day: NST {100 * full.acc_NST.iloc[-1]:.1f}%, IP {100 * full.acc_IP.iloc[-1]:.1f}%, "
  f"NST + IP {100 * full.acc_NSTIP.iloc[-1]:.1f}%")

# Compute weekly break-even share f* = g_kept / (g_kept - g_changed) where IP-rotation losses cancel IP-stable gains.
R("NST + IP minus NST (points), per week of the complete days: all sites | sites whose IP addresses changed | "
  "sites that kept them | share of visits of the former | break-even share")
for w, g in full.groupby((full.day - 1) // 7):
    ga, gc_, gk = (100 * (g[f"acc_NSTIP{s}"] - g[f"acc_NST{s}"]).mean() for s in ("", "_ip_changed", "_ip_kept"))
    share = (g.visits_ip_changed / g.visits).mean()
    R(f"  week {w + 1} (days {g.day.min()}-{g.day.max()}): {ga:+.2f} | {gc_:+.2f} | {gk:+.2f} | {100 * share:.0f}% | "
      + (f"{100 * gk / (gk - gc_):.0f}%" if gk > 0 > gc_ else "n/a"))
worse = full[full.acc_NSTIP < full.acc_NST]
R(f"days on which NST + IP is below NST on all sites: {', '.join(str(d) for d in worse.day) or 'none'}")

# summarize SOTA drift results if sota/run_drift.py has been run
sota = None
sota_csv = config.results_path("sota_drift.csv")
if os.path.exists(sota_csv):
    sota = pd.read_csv(sota_csv)
    sota = sota[sota.day.isin(set(full.day))]
    for attack, g in sota.groupby("attack", sort=False):
        g = g.sort_values("day")
        R(f"{attack:12s} first day {100 * g.accuracy.iloc[0]:.1f}% -> last day {100 * g.accuracy.iloc[-1]:.1f}% "
          f"(range {rng(g, 'accuracy')}; sites whose IP addresses changed {rng(g, 'accuracy_ip_changed')})")

# Plot Figure 11 with the raw daily values (SMOOTH > 1 would apply a centered moving average over that many test days)
SMOOTH = 1


def smooth(y):
    """Apply centered rolling mean over SMOOTH days for smoother visualization.

    Args:
        y: Pandas Series of daily accuracy values.

    Returns:
        Smoothed Series (or y unchanged when SMOOTH <= 1).
    """
    return y.rolling(SMOOTH, center=True, min_periods=1).mean() if SMOOTH > 1 else y
plt.rcParams.update({"font.size": 7, "axes.labelsize": 7, "axes.titlesize": 7, "xtick.labelsize": 6,
                     "ytick.labelsize": 6, "legend.fontsize": 5, "axes.grid": False, "lines.markersize": 2.0, "lines.markeredgewidth": 0.4})
own = [("acc_NST", "NST signatures", dict(color="black", ls="-", marker="o", lw=1.0)),
       ("acc_NSTIP", "NST + IP", dict(color="0.35", ls="--", marker="^", lw=0.8, mfc="white")),
       ("acc_IP", "IP addresses", dict(color="0.6", ls="-", marker="s", lw=0.8))]
SOTA_STYLE = {"HolmesWatson": ("Holmes & Watson", dict(color="0.25", ls="--", marker="P", mfc="white")),
              "CUMUL": ("CUMUL", dict(color="0.55", ls=":", marker="d")),
              "FineWP": ("FineWP", dict(color="0.7", ls="-", marker="v"))}
fig, (a1, a2) = plt.subplots(1, 2, figsize=(plotting.COLUMN_WIDTH, 1.9), sharey=True)
f = full.sort_values("day")
for col, label, st in own:
    if col in f:
        a1.plot(f.day, 100 * smooth(f[col]), label=label, **st)
# reference in (b): the bag of NST signatures, the representation that does not depend on the IP addresses
a2.plot(f.day, 100 * smooth(f.acc_NST), label="NST signatures (this work)", color="black", lw=1.2, marker="o")
if sota is not None:
    for attack in [k for k in SOTA_STYLE if k in set(sota.attack)] + sorted(set(sota.attack) - set(SOTA_STYLE)):
        label, st = SOTA_STYLE.get(attack, (attack, dict(color="0.5", ls=":", marker=".")))
        g = sota[sota.attack == attack].sort_values("day")
        a2.plot(g.day, 100 * smooth(g.accuracy.reset_index(drop=True)).values, label=label, lw=0.8, **st)
for ax, title in [(a1, "(a) Bags of this work"), (a2, "(b) State of the art WF attacks")]:
    ax.set_title(title, fontsize=7)
    ax.set_xlabel("Days since training")
    ax.set_ylim(50, 100)
    ax.set_xlim(0, f.day.max() + 1)
    ax.grid(False)
    ax.set_xticks(range(0, int(f.day.max()) + 1, 7))
    ax.legend(loc="lower left", frameon=True, facecolor="white", edgecolor="none", framealpha=0.9, handlelength=2.2,
              borderpad=0.2, labelspacing=0.15, borderaxespad=0.3)
a1.set_ylabel("Accuracy (%)")
fig.tight_layout(pad=0.3, w_pad=0.6)
plotting.save(fig, "fig_drift.pdf")
R.save()
