#!/usr/bin/env python3
"""Checks that sota/watson.py predicts the same as the authors' released WATSON code, and reproduces the closed-world
accuracy of WATSON on the authors' popular dataset (Table 2 of the paper: 85.3, 91.9, 94.4 and 96.7% with N = 1, 2,
3 and 10 reference samples per site).

Usage: python3 sota/validate/watson_vs_official.py <folder of the released WATSON code> <folder with result_<i>.csv>
       [--compare 300] [--reps 5]
"""
import argparse
import csv
import os
import random
import sys
import time

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from sota.watson import Watson

ap = argparse.ArgumentParser()
ap.add_argument("official_dir")
ap.add_argument("dataset_dir")
ap.add_argument("--compare", type=int, default=300, help="test samples compared with the released code")
ap.add_argument("--reps", type=int, default=5, help="random repetitions per N")
args = ap.parse_args()


def load(i, L=50):
    """Load one result_<i>.csv file from the released H123 dataset.

    Args:
        i: File index (1..40).
        L: Maximum number of flows to retain per visit.

    Returns:
        Tuple (fingerprints_list, labels_list).
    """
    rows = list(csv.reader(open(os.path.join(args.dataset_dir, f"result_{i}.csv"))))
    return [(eval(r[1])[:L], eval(r[2])[:L]) for r in rows], [r[0] for r in rows]


files = {i: load(i) for i in range(1, 41)}

# 1) compare predictions against the reference implementation
sys.path.insert(0, args.official_dir)
os.chdir(args.official_dir)
import watson_attack

random.seed(1)
refs, test = [2, 3, 4], 1
fp_ref = [x for i in refs for x in files[i][0]]
lab_ref = [x for i in refs for x in files[i][1]]
fp_test, lab_test = files[test]
wat = Watson().fit(fp_ref, lab_ref)
idx = list(range(min(args.compare, len(fp_test))))
same = 0
for k in idx:
    _, flags = watson_attack.process_chunk([k], [f[0] for f in fp_test], [f[1] for f in fp_test], lab_test,
                                           [f[0] for f in fp_ref], [f[1] for f in fp_ref], lab_ref, [50, 0.5, 0.24, "watson"])
    same += (flags[0] == 1) == (wat.predict_one(*fp_test[k]) == lab_test[k])
print(f"released code vs port, N=3, first {len(idx)} test samples: same outcome in {same} of {len(idx)}")

# 2) verify Table 2 closed-world accuracy on the popular dataset
paper = {1: 85.3, 2: 91.9, 3: 94.4, 10: 96.7}
for N, ref_acc in paper.items():
    accs, t0 = [], time.time()
    for r in range(args.reps):
        rng = random.Random(100 * N + r)
        sample = rng.sample(range(1, 41), N + 1)
        fp_ref = [x for i in sample[:N] for x in files[i][0]]
        lab_ref = [x for i in sample[:N] for x in files[i][1]]
        fp_test, lab_test = files[sample[-1]]
        pred = Watson().fit(fp_ref, lab_ref).predict(fp_test)
        accs.append(np.mean([p == l for p, l in zip(pred, lab_test)]))
    print(f"N={N:2d}: accuracy {100 * np.mean(accs):.1f} +- {100 * np.std(accs):.1f}% over {args.reps} repetitions "
          f"(paper {ref_acc}%) | {time.time() - t0:.0f} s")
