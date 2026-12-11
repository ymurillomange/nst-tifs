#!/usr/bin/env python3
"""Concept drift evaluation of SOTA attacks on Longitudinal (Fig. 11).

Trains on day 1 and evaluates on subsequent days without retraining, writing used file_ids to results/drift_visits.txt
so analysis/sec08_drift.py evaluates on the identical visit set.
"""
import argparse
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import config, drift
from nstlib.report import Report
from sota import visits
from sota.attacks import ATTACKS

ap = argparse.ArgumentParser()
ap.add_argument("--attacks", nargs="+", default=list(ATTACKS), choices=list(ATTACKS))
a = ap.parse_args()

# keep only visits whose packet capture was parsed into the representation cache
R = Report("sota_drift")
days = visits.long_days()
reps = visits.load_cache("long")
days = [(f, date, v[v.file_id.isin(reps)].reset_index(drop=True)) for f, date, v in days]
# Record the exact visit IDs so analysis/sec08_drift.py evaluates NST and IP bags on the exact same visit subset.
with open(config.results_path(config.DRIFT_VISITS), "w") as fh:
    fh.write("\n".join(x for _, _, v in days for x in v.file_id) + "\n")
ref_file, ref_date, ref = days[0]
ref_ips = drift.address_sets(ref, "ips")
R(f"training day {ref_date.date()} ({os.path.basename(ref_file)}): {len(ref):,} visits of {ref.url.nunique()} sites")
# fit once on day 1 and test on all subsequent days
rows = []
for name in a.attacks:
    model = ATTACKS[name]().fit([reps[f] for f in ref.file_id], ref.url.values)
    for f, date, v in days[1:]:
        v = v[v.url.isin(set(ref.url))].reset_index(drop=True)
        if v.empty:
            continue
        ok = np.array([p == t for p, t in zip(model.predict([reps[x] for x in v.file_id]), v.url)])
        ips = drift.address_sets(v, "ips")
        changed = v.url.isin({u for u in ips.index if drift.jaccard(ref_ips[u], ips[u]) < drift.IP_CHANGE_THRESHOLD}).values
        rows.append(dict(day=(date - ref_date).days, date=str(date.date()), attack=name, accuracy=ok.mean(),
                         accuracy_ip_changed=ok[changed].mean() if changed.any() else np.nan, visits=len(v)))
        R(f"{name:12s} day {rows[-1]['day']:2d} ({rows[-1]['date']}): {100 * ok.mean():.1f}% | IP changed: "
          f"{100 * rows[-1]['accuracy_ip_changed']:.1f}% ({len(v):,} visits)")
out = pd.DataFrame(rows)
csv = config.results_path("sota_drift.csv")
if os.path.exists(csv):  # preserve rows from attacks not included in this run
    old = pd.read_csv(csv)
    out = pd.concat([old[~old.attack.isin(a.attacks)], out])
out.to_csv(csv, index=False)
R.save()
