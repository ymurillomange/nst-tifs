#!/usr/bin/env python3
"""Closed-world comparison of RF, linear SVM, and MLP on count and TF-IDF NST bags (Table VI, Section VIII-B).

Evaluates both random (80/20) and ordered (1-80 / 81-100) splits, writing results/sec08_classifiers.{txt,csv}.
Use --classifiers to run a subset and update only those rows in the CSV.
"""
import argparse
import os
import sys
import time

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfTransformer
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.svm import LinearSVC

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import config, data, models
from nstlib.report import Report

R = Report("sec08_classifiers")
R(f"machine: {config.machine()}")
V = data.load_deep_bags()
y = V.site_id.values
idx = np.arange(len(V))
tr, te = train_test_split(idx, test_size=0.2, stratify=y, random_state=models.SEED)
SPLITS = {"random": (tr, te), "ordered": (idx[V.visit <= 80], idx[V.visit > 80])}


class StreamingRF:
    """Wrapper around nstlib's tree-by-tree random forest to keep train and predict timings separated.

    Attributes:
        X: Cached training feature matrix stored during fit().
        y: Cached training labels stored during fit().
        timing: Dictionary populated with 'train' and 'predict' elapsed seconds.
    """

    def fit(self, X, yy):
        """Store training inputs so tree-by-tree training and prediction run together in predict().

        Args:
            X: Training feature matrix.
            yy: Training class labels.

        Returns:
            Self.
        """
        self.X, self.y, self.timing = X, yy, {}
        return self

    def predict(self, X):
        """Train streaming trees and predict labels for X while recording separate timings.

        Args:
            X: Test feature matrix.

        Returns:
            NumPy array of predicted class labels.
        """
        return models.random_forest_predict(self.X, self.y, X, timing=self.timing)


# Classifiers compared on counts and TF-IDF weighted NST bags.
CLASSIFIERS = [
    ("RF", StreamingRF),
    ("linear SVM", lambda: LinearSVC(C=1.0, max_iter=5000)),
    ("MLP", lambda: MLPClassifier(hidden_layer_sizes=(256,), max_iter=40, early_stopping=True, random_state=models.SEED)),
]
ap = argparse.ArgumentParser()
ap.add_argument("--classifiers", nargs="+", choices=[c for c, _ in CLASSIFIERS], help="run only these")
args = ap.parse_args()
if args.classifiers:
    CLASSIFIERS = [c for c in CLASSIFIERS if c[0] in args.classifiers]
rows = []
for split, (a, b) in SPLITS.items():
    Xa, Xb = models.bag_matrices(V, a, b, ["nst_bag"])
    # fit TF-IDF weighting strictly on the training split
    tfidf = TfidfTransformer().fit(Xa)
    for weighting, (A, B) in [("counts", (Xa, Xb)), ("TF-IDF", (tfidf.transform(Xa), tfidf.transform(Xb)))]:
        for name, make in CLASSIFIERS:
            t0 = time.perf_counter()
            model = make().fit(A, y[a])
            t1 = time.perf_counter()
            pred = model.predict(B)
            t2 = time.perf_counter()
            train_s, predict_s = (model.timing["train"], model.timing["predict"]) if hasattr(model, "timing") else (t1 - t0, t2 - t1)
            rows.append(dict(split=split, classifier=name, weighting=weighting, accuracy=float((pred == y[b]).mean()),
                             train_s=round(train_s, 1), predict_s=round(predict_s, 2), n_train=len(a), n_test=len(b),
                             seconds=round(train_s + predict_s, 1)))
            R(f"[{split:7s}] {name:10s} {weighting:6s} accuracy={100 * rows[-1]['accuracy']:.1f}% | training {train_s:.1f} s | "
              f"prediction {len(b) / predict_s:,.0f} visits/s")
res = pd.DataFrame(rows)
csv = config.results_path("sec08_classifiers.csv")
if args.classifiers and os.path.exists(csv):  # Preserve rows for classifiers we didn't re-run just now
    old = pd.read_csv(csv)
    res = pd.concat([old[~old.classifier.isin(args.classifiers)], res], ignore_index=True)
res.to_csv(csv, index=False)
rf = res[(res.classifier == "RF") & (res.weighting == "counts")].set_index("split")
others = res[(res.classifier != "RF") & (res.weighting == "counts")]
# Guard summary comparisons when --classifiers runs only a subset on a fresh directory
if not rf.empty and not others.empty:
    R(f"other classifiers on counts: {100 * others.accuracy.min():.1f}%-{100 * others.accuracy.max():.1f}% at "
      f"{min(others.seconds / others.split.map(rf.seconds)):.0f}-{max(others.seconds / others.split.map(rf.seconds)):.0f} "
      f"times the time of the RF")
piv = res.pivot_table(index=["split", "classifier"], columns="weighting", values="accuracy")
if "TF-IDF" in piv and "counts" in piv:
    R(f"largest change due to TF-IDF: {100 * (piv['TF-IDF'] - piv['counts']).abs().max():.1f} points")
R.save()
