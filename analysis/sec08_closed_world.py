#!/usr/bin/env python3
"""Closed-world website fingerprinting on Deep (Table VI, Section VIII-B).

Evaluates a 10-tree RF on NST, IP, and NST+IP bags under random and ordered splits, measures tree size,
computes the Bayes-optimal upper bound Acc_max (Eq. 13), and lists the most confused site pairs.
Outputs: results/sec08_closed_world.{txt,json,csv}.
"""
import os
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import config, data, models
from nstlib.report import Report

R = Report("sec08_closed_world")
V = data.load_deep_bags()
y = V.site_id.values
idx = np.arange(len(V))
tr, te = train_test_split(idx, test_size=0.2, stratify=y, random_state=models.SEED)
# compare a stratified 80/20 split against a chronological split (first 80 visits vs last 20)
SPLITS = {"random": (tr, te), "ordered": (idx[V.visit <= 80], idx[V.visit > 80])}
R(f"{V.site_id.nunique():,} sites, {len(V):,} visits | random forest of {models.N_TREES} trees | machine: {config.machine()}")
R.value("machine", config.machine())

# evaluate NST signatures, IP addresses, and both together on both splits
rows, pred_nst = [], None
for split, (a, b) in SPLITS.items():
    for rep, cols in [("NST signatures", ["nst_bag"]), ("IP addresses", ["ip_bag"]), ("NST + IP", ["nst_bag", "ip_bag"])]:
        Xa, Xb = models.bag_matrices(V, a, b, cols)
        t = {}
        pred = models.random_forest_predict(Xa, y[a], Xb, timing=t)
        rows.append(dict(split=split, representation=rep, dims=Xa.shape[1], accuracy=float((pred == y[b]).mean()),
                         train_s=round(t["train"], 1), predict_s=round(t["predict"], 2), n_train=len(a), n_test=len(b),
                         seconds=round(t["train"] + t["predict"], 1)))
        R(f"[{split:7s}] {rep:15s} dims={Xa.shape[1]:6,d} accuracy={100 * rows[-1]['accuracy']:.1f}% | training "
          f"{t['train']:.1f} s | prediction {len(b) / t['predict']:,.0f} visits/s")
        if split == "random" and cols == ["nst_bag"]:
            pred_nst = pred
res = pd.DataFrame(rows)
res.to_csv(config.results_path("sec08_closed_world.csv"), index=False)

# measure depth and leaf counts of the NST random forest on the random split
vec = models.bag_vectorizer(V.nst_bag.values[tr])
rf = RandomForestClassifier(n_estimators=models.N_TREES, random_state=models.SEED).fit(vec.transform(V.nst_bag.values[tr]), y[tr])
depth = [e.get_depth() for e in rf.estimators_]
R(f"NST forest: max_features=sqrt({len(vec.vocabulary_)})={int(np.sqrt(len(vec.vocabulary_)))} | depth: median "
  f"{np.median(depth):g} (min {min(depth)}, max {max(depth)}) | leaves: median {np.median([e.get_n_leaves() for e in rf.estimators_]):,.0f}")
del rf

# Compute Acc_max bound (Eq. 13): an optimal classifier can at best guess the majority site per identical visit bag.
ct = pd.DataFrame({"bag": V.nst_bag, "site": y}).groupby(["bag", "site"]).size().rename("n").reset_index()
amb = ct.groupby("bag").site.nunique()
acc_max = ct.groupby("bag").n.max().sum() / len(V)
R(f"Acc_max = {100 * acc_max:.1f}% | distinct bags {V.nst_bag.nunique():,}, shared by several sites {int((amb > 1).sum())}, "
  f"covering {int(V.nst_bag.isin(set(amb[amb > 1].index)).sum()):,} visits")
R.value("acc_max", acc_max)
# list the five most frequently confused site pairs on the NST random split
urls = V.drop_duplicates("site_id").set_index("site_id").url
own = V.groupby("site_id").n_own.median()
pairs = pd.Series([tuple(sorted(p)) for p in zip(y[te], pred_nst) if p[0] != p[1]]).value_counts().head(5)
R("most confused pairs (random split, NST): " + " | ".join(
    f"{urls[a]} ({own[a]:g} own conn.) <-> {urls[b]} ({own[b]:g}): {n}" for (a, b), n in pairs.items()))

R.save()
