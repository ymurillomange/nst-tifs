#!/usr/bin/env python3
"""Random forest cross-validation, hyperparameter sensitivity, and scalability curves (Fig. 8, Section VIII-B).

Runs 10-fold CV, tree-count/depth sweeps, training-visit and monitored-site scaling curves, and the error-floor
check. Slow (~2 hours). Outputs: results/figures/fig_wf_curves.pdf, results/sec08_rf_evaluation.{txt,json}.
"""
import os
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.metrics import f1_score, precision_score, recall_score
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import make_pipeline

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import data, models, plotting
from nstlib.plotting import plt
from nstlib.report import Report

R = Report("sec08_rf_evaluation")
SEED = models.SEED
T = models.N_TREES
V = data.load_deep_bags()
X, y = V.nst_bag, V.site_id.astype(str)
R(f"{y.nunique():,} sites, {len(V):,} visits | random forest of {T} trees")

# run 10-fold stratified cross-validation and macro precision/recall/F1
cv = cross_val_score(make_pipeline(CountVectorizer(token_pattern=r"\S+", lowercase=False),
                                   RandomForestClassifier(n_estimators=T, n_jobs=-1, random_state=SEED)),
                     X, y, cv=StratifiedKFold(n_splits=10, shuffle=True, random_state=SEED), scoring="accuracy")
R(f"10-fold cross-validation: {100 * cv.mean():.2f}% +- {100 * cv.std():.2f}%")
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=SEED)
vec = models.bag_vectorizer(Xtr)
pred = RandomForestClassifier(n_estimators=T, n_jobs=-1, random_state=SEED).fit(vec.transform(Xtr), ytr).predict(vec.transform(Xte))
R(f"random split: accuracy {100 * (pred == yte.values).mean():.1f}% | macro precision {precision_score(yte, pred, average='macro'):.3f} "
  f"| recall {recall_score(yte, pred, average='macro'):.3f} | F1 {f1_score(yte, pred, average='macro'):.3f}")
R.value("kfold_mean", float(cv.mean()))

# sweep number of trees and max tree depth on the random split
yi = V.site_id.values
tr6, te6 = train_test_split(np.arange(len(V)), test_size=0.2, stratify=yi, random_state=SEED)
A, B = models.bag_matrices(V, tr6, te6, ["nst_bag"])
for n in [5, 10, 20, 40]:
    R(f"{n:2d} trees: accuracy {100 * models.rf_accuracy(A, yi[tr6], B, yi[te6], n_trees=n):.1f}%")
for d in [5, 10, 20, 50]:
    R(f"10 trees, depth limited to {d}: accuracy {100 * models.rf_accuracy(A, yi[tr6], B, yi[te6], max_depth=d):.1f}%")

# measure accuracy vs number of training visits per site (Fig. 8a)
visits = []
groups = list(V.groupby(V.site_id.astype(str)))  # group by string site_id
for n in [1, 5, 10, 50, 80, 90]:
    tr = pd.concat([g.iloc[:n] for _, g in groups])
    te = pd.concat([g.iloc[n:] for _, g in groups if len(g) > n])
    v = models.bag_vectorizer(tr.nst_bag)
    acc = models.rf_accuracy(v.transform(tr.nst_bag), tr.site_id.astype(str).values, v.transform(te.nst_bag),
                             te.site_id.astype(str).values)
    visits.append((n, acc))
    R(f"{n:2d} training visits per site: accuracy {100 * acc:.1f}%")

# Measure accuracy vs number of monitored sites across 3 random site orderings (Fig. 8b).
sites = V.site_id.astype(str).unique()
sizes = list(range(50, len(sites), 50)) + [len(sites)]
acc = np.zeros((3, len(sizes)))
for seed in range(3):
    order = np.random.default_rng(SEED + seed).permutation(sites)
    for j, k in enumerate(sizes):
        sub = V[V.site_id.astype(str).isin(order[:k])]
        a, b, ya, yb = train_test_split(sub.nst_bag, sub.site_id.astype(str), test_size=0.2, stratify=sub.site_id.astype(str),
                                        random_state=SEED + seed)
        v = models.bag_vectorizer(a)
        acc[seed, j] = models.rf_accuracy(v.transform(a), ya.values, v.transform(b), yb.values)
scal = pd.DataFrame({"sites": sizes, "mean": acc.mean(0), "std": acc.std(0)})
R(f"monitored sites: {100 * scal['mean'][scal.sites == 100].iloc[0]:.1f}% with 100 sites, {100 * scal['mean'].iloc[-1]:.1f}% "
  f"with {sizes[-1]:,} (largest standard deviation {100 * scal['std'][scal.sites >= 100].max():.2f} points)")


# Evaluate error floor (Fig. 8c): drop sites with few own connections to isolate the multi-site signature collision floor.
def acc_max(d):
    """Compute Bayes-optimal accuracy upper bound over NST bags in subset d.

    Args:
        d: Visit-bag DataFrame containing nst_bag and site_id.

    Returns:
        Maximum achievable accuracy in [0.0, 1.0].
    """
    ct = d.groupby(["nst_bag", "site_id"]).size().rename("n").reset_index()
    return ct.groupby("nst_bag").n.max().sum() / len(d)


median_own = V.groupby("site_id").n_own.median()
floor = []
for k in [0, 2, 3]:
    d = V[V.site_id.map(median_own) >= k].reset_index(drop=True)
    a, b = train_test_split(np.arange(len(d)), test_size=0.2, stratify=d.site_id, random_state=SEED)
    v = models.bag_vectorizer(d.nst_bag)
    Xd = v.transform(d.nst_bag)
    rf = RandomForestClassifier(n_estimators=T, n_jobs=1, random_state=SEED).fit(Xd[a], d.site_id.values[a])
    floor.append((k, d.site_id.nunique(), acc_max(d), (rf.predict(Xd[b]) == d.site_id.values[b]).mean()))
    R(f"sites with median own connections >= {k}: {floor[-1][1]:,} sites | Acc_max {100 * floor[-1][2]:.1f}% | RF {100 * floor[-1][3]:.1f}%")
    del rf

# plot Figure 8 (3-panel RF evaluation summary)
plt.rcParams.update({"font.size": 7, "axes.labelsize": 7, "axes.titlesize": 7, "xtick.labelsize": 6,
                     "ytick.labelsize": 6, "legend.fontsize": 6, "axes.grid": False})
fig, (a1, a2, a3) = plt.subplots(1, 3, figsize=(plotting.COLUMN_WIDTH, 1.75), sharey=True)
a1.plot([v[0] for v in visits], [100 * v[1] for v in visits], marker="o", ms=2.5, color="black", lw=1.0)
a1.set_xscale("log")
a1.set_xlabel("Training visits per site")
a1.set_ylabel("Accuracy (\\%)")
a1.set_xticks([1, 10, 100])
a1.set_xticklabels(["1", "10", "100"])
a1.set_ylim(70, 100)
a1.set_title("(a) Profiling cost", fontsize=7)
a2.fill_between(scal.sites, 100 * (scal["mean"] - scal["std"]), 100 * (scal["mean"] + scal["std"]), color="0.8", lw=0)
a2.plot(scal.sites, 100 * scal["mean"], color="black", lw=1.0)
a2.set_xlabel("Monitored sites")
a2.set_xticks([0, 500, 1000, 1500])
a2.set_title("(b) Scalability", fontsize=7)
x = np.arange(len(floor))
w = 0.38
a3.bar(x - w / 2, [100 * f[2] - 70 for f in floor], w, bottom=70, color="0.75", edgecolor="black", lw=0.4, label=r"$\mathrm{Acc}_{\max}$")
a3.bar(x + w / 2, [100 * f[3] - 70 for f in floor], w, bottom=70, color="black", label="RF")
a3.set_xticks(x)
a3.set_xticklabels(["All" if f[0] == 0 else f"$\\geq${f[0]}" for f in floor])
a3.set_xlabel("Own connections")
a3.set_title("(c) Error floor", fontsize=7)
a3.legend(loc="lower center", frameon=True, facecolor="white", edgecolor="none", framealpha=1, handlelength=1.0,
          borderaxespad=0.4, ncol=1)
fig.tight_layout(pad=0.3, w_pad=0.5)
plotting.save(fig, "fig_wf_curves.pdf")
R.values.update(training_visits=visits, scalability=scal.to_dict("list"), error_floor=floor)
R.save()
