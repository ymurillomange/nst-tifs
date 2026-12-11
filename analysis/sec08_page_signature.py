#!/usr/bin/env python3
"""Page-load stability and multiset Jaccard similarity of NST bags in Deep (Fig. 7, Section VIII-A).

Computes connection counts, first-party vs. third-party shares, per-site CV, intra/inter-class Jaccard
similarities (Eq. 12), and 1-NN accuracy. Outputs: results/figures/fig_cv_jaccard.pdf, sec08_page_signature.{txt,json}.
"""
import os
import sys

import numpy as np
import pandas as pd
from matplotlib.lines import Line2D
from scipy.spatial.distance import cdist

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import data, plotting
from nstlib.plotting import plt
from nstlib.report import Report

R = Report("sec08_page_signature")

# compute median connections per visit and first-party vs third-party shares
df = data.load_deep(["site_id", "visit", "url", "server_name", "base_domain"])
background = df.server_name.isin(data.BACKGROUND_SNIS)
first_party = ~background & (df.base_domain.str.lower() == data.normalize_url(df.url))
per_visit = pd.DataFrame({"n": 1, "own": ~background}).groupby([df.site_id, df.visit]).sum()
R(f"connections per visit: median {per_visit.n.median():g} ({per_visit.own.median():g} without background traffic) | "
  f"first-party: {100 * first_party.sum() / (~background).sum():.1f}% of the own connections, third-party: "
  f"{100 - 100 * first_party.sum() / (~background).sum():.1f}%")

# compute coefficient of variation (CV) of connections per visit for each site
bags = data.load_deep_bags()
cv = bags.groupby("site_id").n_conn.agg(lambda s: s.std() / s.mean() * 100 if s.mean() > 0 else np.nan).dropna()
R(f"CV of the connections per visit: median {cv.median():.1f}% | sites below 10%: {100 * (cv < 10).mean():.1f}% | "
  f"below 30%: {100 * (cv < 30).mean():.1f}%")

# Build dense multiset count matrix X for Jaccard similarity (Eq. 12).
tokens = bags.nst_bag.fillna("").str.split()
vocab = {t: i for i, t in enumerate(sorted({t for l in tokens for t in l}))}
X = np.zeros((len(bags), len(vocab)), dtype=np.float64)
for r, l in enumerate(tokens):
    for t in l:
        X[r, vocab[t]] += 1
y = bags.site_id.values
sites = np.unique(y)
site_pos = np.searchsorted(sites, y)


def jaccard(A, B, block=20000):
    """Compute pairwise multiset Jaccard similarity between rows of A and B via L1 distance.

    Uses sum(min) = (|a| + |b| - L1) / 2 and sum(max) = (|a| + |b| + L1) / 2.

    Args:
        A: 2D non-negative count matrix of shape (n_a, n_features).
        B: 2D non-negative count matrix of shape (n_b, n_features).
        block: Row chunk size for A to cap memory usage in cdist.

    Returns:
        Float32 matrix of shape (n_a, n_b) with multiset Jaccard similarities in [0, 1].
    """
    sa, sb = A.sum(1), B.sum(1)
    J = np.empty((len(A), len(B)), np.float32)
    for i in range(0, len(A), block):
        D = cdist(A[i:i + block], B, "cityblock")
        S = sa[i:i + block, None] + sb[None, :]
        J[i:i + block] = np.where(S + D == 0, 1.0, (S - D) / np.maximum(S + D, 1e-12))
    return J


rng = np.random.default_rng(42)
per_site, nn_acc = {}, {}
# evaluate three site representatives: first visit, one random visit, and site centroid
for rep in ["first", "random", "centroid"]:
    refs, keep = [], np.ones(len(y), bool)
    for s in sites:
        m = np.where(y == s)[0]
        if rep == "first":
            refs.append(X[m[0]])
            keep[m[0]] = False  # exclude reference visit from test queries
        elif rep == "random":
            k = rng.choice(m)
            refs.append(X[k])
            keep[k] = False
        else:
            refs.append(X[m].mean(0))
    J = jaccard(X[keep], np.array(refs))
    yk = site_pos[keep]
    rows = np.arange(len(J))
    own = J[rows, yk].copy()
    # Mask self-similarity temporarily before taking medians/maxima over other classes, then restore it for 1-NN argmax.
    J[rows, yk] = np.nan
    nn_acc[rep] = float((np.where(np.isnan(J), own[:, None], J).argmax(1) == yk).mean())
    per_site[rep] = pd.DataFrame(dict(s=yk, inter=np.nanmedian(J, 1), closest=np.nanmax(J, 1))).groupby("s").median()
# compute median intra-class similarity over upper-triangular visit pairs per site
intra = np.array([np.median(jaccard(X[y == s], X[y == s])[np.triu_indices((y == s).sum(), 1)]) for s in sites])
R(f"intra-class similarity (median over pairs of visits): {100 * np.median(intra):.1f}%")
for rep, d in per_site.items():
    R(f"representative {rep:8s}: inter-class {100 * d.inter.median():.1f}% | closest other site {100 * d.closest.median():.1f}% | "
      f"sites with intra > inter: {100 * (intra > d.inter.values).mean():.1f}% | with intra > closest: "
      f"{100 * (intra > d.closest.values).mean():.1f}% | 1-NN accuracy {100 * nn_acc[rep]:.1f}%")
R.value("cv_median", float(cv.median()))
R.value("intra_median", float(np.median(intra)))
R.value("nn_random", nn_acc["random"])
R.value("nn_first", nn_acc["first"])

# plot Figure 7 (CDFs of page-load CV and multiset Jaccard similarity)
plt.rcParams.update({"font.size": 7, "axes.labelsize": 7, "axes.titlesize": 7, "xtick.labelsize": 6,
                     "ytick.labelsize": 6, "legend.fontsize": 6, "axes.grid": False})


def cdf(v):
    """Compute empirical CDF coordinates for a 1D array of values.

    Args:
        v: 1D numeric array-like.

    Returns:
        Tuple (sorted_values, cumulative_fractions).
    """
    return np.sort(v), np.arange(1, len(v) + 1) / len(v)


fig, (a1, a2) = plt.subplots(1, 2, figsize=(plotting.COLUMN_WIDTH, 1.85), sharey=True)
cvs = np.sort(cv.values)
a1.step(*cdf(cvs), color="black", where="post", lw=1.1)
for x, dx in [(10, 1.2), (30, -1.2)]:
    f = (cvs < x).mean()
    a1.axvline(x, ls=":", color="0.5", lw=0.7)
    a1.plot([x], [f], "o", ms=2.5, color="black")
    a1.annotate(f"{f * 100:.1f}\\%", (x, f), xytext=(x + dx, f - 0.13), ha="left" if dx > 0 else "right", fontsize=6)
a1.annotate(f"median {np.median(cvs):.1f}\\%", (np.median(cvs), 0.5), xytext=(13, 0.42), fontsize=6,
            arrowprops=dict(arrowstyle="-", lw=0.5, color="0.4"))
a1.set_xlim(0, 40)
a1.set_ylim(0, 1.02)
a1.set_xlabel(r"$\mathrm{CV}_w$ of connections per visit (\%)")
a1.set_ylabel("Fraction of sites")
a1.set_title("(a) Page-load variability", fontsize=7)
reps = [("first", "First visit", "-"), ("random", "Random visit", "--"), ("centroid", "Centroid", ":")]
a2.step(*cdf(100 * intra), where="post", color="black", lw=1.1)
for rep, _, ls in reps:
    for c, color in [("inter", "0.65"), ("closest", "0.4")]:
        a2.step(*cdf(100 * per_site[rep][c].values), where="post", ls=ls, color=color, lw=1.0)
a2.text(25, 0.50, "inter-class", color="0.5", fontsize=6, ha="left")
a2.text(57, 0.30, "closest\nother class", color="0.3", fontsize=6, ha="right", linespacing=0.9)
a2.text(77, 0.26, "intra-\nclass", color="black", fontsize=6, ha="center", linespacing=0.9)
a2.legend(handles=[Line2D([], [], color="0.4", ls=ls, lw=1.0, label=lab) for _, lab, ls in reps],
          loc="upper left", bbox_to_anchor=(0.25, 1.0), frameon=True, facecolor="white", edgecolor="none",
          framealpha=1, handlelength=1.5, borderpad=0.2, labelspacing=0.25, title="Representative", title_fontsize=6)
a2.set_xlim(0, 101)
a2.set_xlabel("Multiset Jaccard similarity (\\%)")
a2.set_title("(b) Intra- vs. inter-class similarity", fontsize=7)
fig.tight_layout(pad=0.3, w_pad=0.8)
plotting.save(fig, "fig_cv_jaccard.pdf")
R.save()
