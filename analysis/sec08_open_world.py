#!/usr/bin/env python3
"""Open-world website fingerprinting on Deep and Wide (Fig. 9, Section VIII-C).

Monitors 1,000 Deep sites, trains a background class on half the remaining Deep sites, and evaluates TPR/FPR against
unseen Deep sites and long-tail Wide sites. Also verifies campaign-artifact bias when training the background class
on Wide. Outputs: results/figures/fig_openworld_wide.pdf, results/sec08_open_world.{txt,csv}.
"""
import os
import sys

import numpy as np
import pandas as pd
from matplotlib.lines import Line2D
from scipy.sparse import hstack

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import config, data, models, plotting
from nstlib.plotting import plt
from nstlib.report import Report

R = Report("sec08_open_world")
SEED = 7
N_MONITORED = 1000
TRAIN_VISITS = 80
THRESHOLDS = [0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.99, 1.0]  # 10 trees give 0.1 steps
REPS = {"NST": ["nst_bag"], "IP": ["ip_bag"], "NST+IP": ["nst_bag", "ip_bag"]}
FIXED_FPR = [0.03, 0.05, 0.07, 0.10]

# load Deep and Wide visit bags and isolate Wide sites absent from Deep
D = data.load_deep_bags()
D["site"] = data.normalize_url(D.url)
W = data.visit_bags(data.load_wide(["site_id", "visit", "url", "dst_ip", "server_name", "signature"]))
W = W[W.n_own > 0].reset_index(drop=True)
W["site"] = data.normalize_url(W.url)
W_new = W[~W.site.isin(set(D.site))].reset_index(drop=True)  # long tail: sites in Wide not in Deep

# Partition Deep sites into monitored, background-train, and never-seen-test sets.
sites = D.site_id.unique().copy()
np.random.default_rng(SEED).shuffle(sites)
n_half = (len(sites) - N_MONITORED) // 2
mon, unk_train, unk_test = set(sites[:N_MONITORED]), set(sites[N_MONITORED:N_MONITORED + n_half]), set(sites[N_MONITORED + n_half:])
m, ut, ue = D.site_id.isin(mon), D.site_id.isin(unk_train), D.site_id.isin(unk_test)
train = (m | ut) & (D.visit <= TRAIN_VISITS)
test = (m | ue) & (D.visit > TRAIN_VISITS)
labels = np.where(m, D.site_id, -1)
R(f"monitored={len(mon)} | unmonitored: background class {len(unk_train)}, never seen in Deep {len(unk_test)} | "
  f"never seen in Wide: {W_new.site.nunique():,} sites, {len(W_new):,} visits")


def decide(classes, P):
    """Extract top monitored site prediction, its probability, and the background (-1) probability.

    Args:
        classes: Array of class labels aligned with columns of P (monitored site_ids and -1).
        P: Predicted probability matrix of shape (n_samples, n_classes).

    Returns:
        Tuple (best_monitored_class, best_monitored_prob, background_prob).
    """
    p_other = P[:, classes == -1].ravel()
    Pm = P.copy()
    # mask out the background column before picking the best monitored class
    Pm[:, classes == -1] = -1
    return classes[Pm.argmax(1)], Pm.max(1), p_other


rows = []


def matrices(cols, fit, *others):
    """Build sparse count matrices for fit and evaluation splits using vocabularies fitted on fit.

    Args:
        cols: List of bag column names to vectorize and concatenate.
        fit: Training DataFrame used to fit vocabularies.
        *others: Additional DataFrames to transform with the same vocabularies.

    Returns:
        List of CSR sparse matrices for [fit, *others].
    """
    vecs = [models.bag_vectorizer(fit[c]) for c in cols]
    return [hstack([v.transform(d[c]) for v, c in zip(vecs, cols)]).tocsr() for d in (fit,) + others]


# evaluate open-world TPR and FPR across thresholds for NST, IP, and NST+IP
for rep, cols in REPS.items():
    Xtr, Xte, Xw = matrices(cols, D[train], D[test], W_new)
    classes, (P, Pw) = models.random_forest_proba(Xtr, labels[train], [Xte, Xw])
    yt = labels[test]
    best, conf, other = decide(classes, P)
    _, conf_w, other_w = decide(classes, Pw)
    is_mon = yt != -1
    for th in THRESHOLDS:
        # classify as monitored only if top monitored probability meets threshold and beats background
        pred = (conf >= th) & (conf > other)
        pred_w = (conf_w >= th) & (conf_w > other_w)
        rows.append(dict(representation=rep, threshold=th, TPR=(pred & is_mon & (best == yt)).sum() / is_mon.sum(),
                         FPR_deep=(pred & ~is_mon).sum() / max(1, (~is_mon).sum()), FPR_wide=pred_w.mean()))
        R(f"[{rep:3s}] threshold={th:<4g} TPR={100 * rows[-1]['TPR']:.1f}% FPR(Deep)={100 * rows[-1]['FPR_deep']:.1f}% "
          f"FPR(Wide)={100 * rows[-1]['FPR_wide']:.1f}%")
res = pd.DataFrame(rows)
res.to_csv(config.results_path("sec08_open_world.csv"), index=False)
for col, name in [("FPR_deep", "Deep"), ("FPR_wide", "Wide")]:
    for rep in REPS:
        r = res[res.representation == rep]
        best = [r[r[col] <= f].TPR.max() for f in FIXED_FPR]
        R(f"TPR at FPR on {name:4s} <= " + ", ".join(f"{100 * f:g}%: {'--' if np.isnan(b) else f'{100 * b:.1f}%'}"
                                                   for f, b in zip(FIXED_FPR, best)) + f" | {rep} (lowest FPR {100 * r[col].min():.1f}%)")

# Sanity check: train the background class on Wide instead of Deep to catch campaign-artifact leakage.
rng = np.random.default_rng(SEED)
for _, g in D.groupby("site_id"):  # Advance rng once per site to keep the Wide random split identical to the main experiment.
    rng.integers(len(g))
W_mon = W[W.site.isin(set(D.site))].copy()
W_mon["site_id"] = W_mon.site.map(D.drop_duplicates("site").set_index("site").site_id).astype(int)
names = np.array(sorted(W_new.site.unique()), dtype=object)
rng.shuffle(names)
w_train = W_new.site.isin(set(names[: len(names) // 2])).values
tr = (D.visit <= TRAIN_VISITS).values
for rep, col in [("NST", "nst_bag"), ("IP", "ip_bag")]:
    vec = models.bag_vectorizer(list(D.loc[tr, col]) + list(W_new.loc[w_train, col]))
    y_tr = np.r_[D.site_id.values[tr], -np.ones(w_train.sum(), int)]
    classes, (Pd, Pw) = models.random_forest_proba(vec.transform(list(D.loc[tr, col]) + list(W_new.loc[w_train, col])), y_tr,
                                                   [vec.transform(D.loc[~tr, col]), vec.transform(W_mon[col])])
    other = classes == -1

    def tpr(P, yt):
        """Compute closed-set recognition accuracy when background class -1 competes against monitored classes.

        Args:
            P: Probability matrix of shape (n_samples, n_classes).
            yt: Ground-truth site_id array for monitored visits.

        Returns:
            Fraction of monitored visits assigned to their true site_id.
        """
        pred = np.where(P[:, other].ravel() >= P[:, ~other].max(1), -1, classes[~other][P[:, ~other].argmax(1)])
        return (pred == yt).mean()
    R(f"[check, {rep}] background class from Wide: monitored sites recognized with their visits of Deep "
      f"{100 * tpr(Pd, D.site_id.values[~tr]):.1f}%, with their visit of Wide {100 * tpr(Pw, W_mon.site_id.values):.1f}%")

# plot Figure 9 (ROC-like TPR vs FPR curves on unseen Deep and Wide sites)
plt.rcParams.update({"font.size": 7, "axes.labelsize": 7, "axes.titlesize": 7, "xtick.labelsize": 6,
                     "ytick.labelsize": 6, "legend.fontsize": 6, "axes.grid": False})
d = res[res.threshold.round(2).isin([0.5, 0.6, 0.7, 0.8, 0.9])]  # thresholds plotted in the figure
style = {"NST": ("black", "-", "o", "NST signatures"), "IP": ("0.5", "--", "s", "IP addresses"),
         "NST+IP": ("0.3", ":", "^", "NST + IP")}
fig, axs = plt.subplots(1, 2, figsize=(plotting.COLUMN_WIDTH, 1.9), sharey=True)
for ax, col, title in [(axs[0], "FPR_deep", "(a) Never-seen sites of the Deep dataset"), (axs[1], "FPR_wide", "(b) Never-seen sites of the Wide dataset")]:
    for rep, (c, ls, mk, _) in style.items():
        x = d[d.representation == rep].sort_values("threshold")
        ax.plot(100 * x[col], 100 * x.TPR, color=c, ls=ls, marker=mk, ms=2.5, lw=1.0)
        if rep == "NST" and col == "FPR_deep":
            for r in x.itertuples():
                ax.annotate(f"{r.threshold:g}", (100 * getattr(r, col), 100 * r.TPR), xytext=(1, -7),
                            textcoords="offset points", fontsize=5)
    ax.set_xlabel("FPR (%)")
    ax.set_title(title, fontsize=7)
    ax.set_xlim(0, 100 * d[["FPR_deep", "FPR_wide"]].values.max() + 1.5)
axs[0].set_ylabel("TPR (%)")
axs[0].set_ylim(top=100)
axs[0].legend(handles=[Line2D([], [], color=c, ls=ls, marker=mk, ms=2.5, lw=1.0, label=lab) for c, ls, mk, lab in style.values()],
              loc="lower right", frameon=False, handlelength=2.0)
fig.tight_layout(pad=0.3, w_pad=0.6)
plotting.save(fig, "fig_openworld_wide.pdf")
R.save()
