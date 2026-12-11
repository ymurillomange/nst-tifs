#!/usr/bin/env python3
"""Closed-world evaluation of SOTA attacks on Deep (Table VI).

Uses the same valid visits and random/ordered splits as sec08_closed_world.py, skipping visits without an extracted
capture. Set SOTA_JOBS=1 when comparing runtimes against the NST classifiers.
"""
import argparse
import os
import sys
import time

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import config, models
from nstlib.report import Report
from sota import visits
from sota.attacks import ATTACKS

ap = argparse.ArgumentParser()
ap.add_argument("--attacks", nargs="+", default=list(ATTACKS), choices=list(ATTACKS))
ap.add_argument("--splits", nargs="+", default=["random", "ordered"], choices=["random", "ordered"])
a = ap.parse_args()

# Load Deep visits in the exact order used by sec08_closed_world.py so train/test splits line up 1-to-1.
R = Report("sota_closed_world")
V = visits.deep_visits()
y = V.site_id.values
idx = np.arange(len(V))
tr, te = train_test_split(idx, test_size=0.2, stratify=y, random_state=models.SEED)
splits = {"random": (tr, te), "ordered": (idx[V.visit.values <= 80], idx[V.visit.values > 80])}
reps = visits.load_cache("deep")
has = np.array([f in reps for f in V.file_id])
R(f"Deep: {len(V):,} valid visits, {has.sum():,} with an extracted capture ({len(V) - has.sum():,} left out)")

# load existing CSV so partial --attacks runs preserve previously computed rows
csv = config.results_path("sota_closed_world.csv")
table = pd.read_csv(csv, dtype={"dims": str}).set_index("attack") if os.path.exists(csv) else pd.DataFrame(
    columns=["dims", "random", "ordered", "seconds"]).rename_axis("attack")
for name in a.attacks:
    row = table.loc[name].to_dict() if name in table.index else {}
    for split in a.splits:
        tr_i, te_i = (s[has[s]] for s in splits[split])
        if len(te_i) == 0 or len(tr_i) == 0:
            R(f"[{split:7s}] {name:12s} no visits to train or test")
            continue
        t0 = time.perf_counter()
        model = ATTACKS[name]().fit([reps[V.file_id[i]] for i in tr_i], y[tr_i])
        t1 = time.perf_counter()
        pred = model.predict([reps[V.file_id[i]] for i in te_i])
        secs, train_s, predict_s = time.perf_counter() - t0, t1 - t0, time.perf_counter() - t1
        acc = float(np.mean([p == t for p, t in zip(pred, y[te_i])]))
        R(f"[{split:7s}] {name:12s} accuracy {100 * acc:.1f}% | {len(tr_i):,} train / {len(te_i):,} test visits | "
          f"{secs:.0f} s | {model.describe()}")
        row[split] = acc
        row["dims"] = str(model.dims)
        if split == "random":
            row.update(seconds=round(secs, 1), train_s=round(train_s, 1), predict_s=round(predict_s, 2),
                       n_train=len(tr_i), n_test=len(te_i))
    table = pd.concat([table.drop(index=name, errors="ignore"), pd.DataFrame([row], index=pd.Index([name], name="attack"))])
    table.to_csv(csv)
R.save()
