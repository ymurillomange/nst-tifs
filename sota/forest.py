"""Random forest trained one tree at a time (for ~1,600 classes a full forest does not fit in memory).

Equivalent to sklearn's RandomForestClassifier (bootstrap samples, max_features='sqrt', Gini, averaged class
probabilities, importances averaged over the trees), as nstlib.models.random_forest_proba, plus max_depth, the
feature importances and parallel training of the trees (each worker trains a block of trees and returns the summed
probabilities, so memory stays bounded).
"""
import gc
import os
from multiprocessing import get_context

import numpy as np
from sklearn.tree import DecisionTreeClassifier

_G = {}


def _block(args):
    """Train one worker's share of trees and return summed test probabilities and feature importances.

    Args:
        args: Tuple (seeds_list, max_depth) for this worker.

    Returns:
        Tuple (accumulated_test_probas, summed_feature_importances).
    """
    seeds, max_depth = args
    X, y, tests, classes = _G["X"], _G["y"], _G["tests"], _G["classes"]
    pos = {c: i for i, c in enumerate(classes)}
    acc = [np.zeros((T.shape[0], len(classes)), np.float32) for T in tests]
    imp = np.zeros(X.shape[1])
    n = X.shape[0]
    for boot_seed, tree_seed in seeds:
        # Sample with replacement using the exact seed schedule so parallel vs sequential results match.
        idx = np.random.RandomState(boot_seed).randint(0, n, n)
        t = DecisionTreeClassifier(max_features="sqrt", max_depth=max_depth, random_state=tree_seed).fit(X[idx], y[idx])
        imp += t.feature_importances_
        cols = np.array([pos[c] for c in t.classes_])
        for a, T in zip(acc, tests):
            # Chunk test predictions so per-worker probability arrays stay small.
            for i0 in range(0, T.shape[0], 20000):
                a[i0:i0 + 20000, cols] += t.predict_proba(T[i0:i0 + 20000]).astype(np.float32)
        del t
        gc.collect()
    return acc, imp


def forest(X, y, tests=(), n_trees=100, seed=42, max_depth=None, jobs=None):
    """Train n_trees in parallel via fork and accumulate averaged probabilities and feature importances.

    Args:
        X: Training feature matrix.
        y: Training class labels.
        tests: Sequence of test feature matrices to score.
        n_trees: Number of trees in the forest.
        seed: Random seed controlling bootstrap sampling and tree seeds.
        max_depth: Optional maximum tree depth.
        jobs: Number of worker processes (defaults to SOTA_JOBS or CPU count).

    Returns:
        Tuple (classes, probas_list, mean_feature_importances).
    """
    y = np.asarray(y)
    classes = np.unique(y)
    rng = np.random.RandomState(seed)
    seeds = [(rng.randint(2**31 - 1), rng.randint(2**31 - 1)) for _ in range(n_trees)]
    jobs = max(1, min(jobs or int(os.environ.get("SOTA_JOBS", os.cpu_count() or 1)), n_trees))
    blocks = [seeds[i::jobs] for i in range(jobs)]
    # share read-only arrays across forked workers without copying via global dict
    _G.update(X=X, y=y, tests=list(tests), classes=classes)
    if jobs == 1:
        results = [_block((blocks[0], max_depth))]
    else:
        with get_context("fork").Pool(jobs) as pool:
            results = pool.map(_block, [(b, max_depth) for b in blocks])
    _G.clear()
    probas = [sum(r[0][k] for r in results) / n_trees for k in range(len(tests))]
    importances = sum(r[1] for r in results) / n_trees
    return classes, probas, importances
