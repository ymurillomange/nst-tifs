"""Three state-of-the-art website fingerprinting attacks with a common fit(reps, labels) / predict(reps) interface.

reps are the per-visit representations from sota/representations.py; deviations needed to scale to ~130,000
training visits across ~1,600 sites are noted in sota/README.txt.
"""
import os
from collections import Counter
from multiprocessing import get_context

import numpy as np
from sklearn.model_selection import GridSearchCV, StratifiedKFold
from sklearn.preprocessing import MinMaxScaler
from sklearn.svm import SVC

from . import representations as R
from .forest import forest
from .watson import Watson

SEED = 42
JOBS = int(os.environ.get("SOTA_JOBS", os.cpu_count() or 1))


def _predict_classes(classes, proba):
    """Convert class probability matrix into hard argmax predictions.

    Args:
        classes: Array of class labels aligned with columns of proba.
        proba: 2D probability array of shape (n_samples, n_classes).

    Returns:
        1D array of predicted class labels.
    """
    return classes[proba.argmax(1)]


class CUMUL:
    """Panchenko et al. (NDSS 2016) CUMUL attack using 104 cumulative packet-size features and an RBF SVM.

    Attributes:
        name: Attack identifier string.
        layer: Traffic layer ('tcp' or 'tls').
        grid_sites: Number of random training sites used for (C, gamma) cross-validation.
        iqr: Whether to drop per-site incoming-byte IQR outliers before training.
    """
    name = "CUMUL"

    def __init__(self, layer=os.environ.get("CUMUL_LAYER", "tcp"), grid_sites=int(os.environ.get("CUMUL_GRID_SITES", 100)),
                 iqr=os.environ.get("CUMUL_IQR", "1") == "1"):
        """Configure CUMUL attack hyperparameters.

        Args:
            layer: Feature layer key ('tcp' or 'tls').
            grid_sites: Number of classes to subsample during SVM grid search.
            iqr: Whether to apply per-class IQR outlier filtering on S_in.
        """
        self.layer = layer
        self.grid_sites = grid_sites
        self.iqr = iqr

    def _X(self, reps):
        """Stack pre-extracted CUMUL feature vectors for a list of visit representations.

        Args:
            reps: Sequence of per-visit representation dicts.

        Returns:
            2D float64 NumPy array of shape (len(reps), 104).
        """
        return np.stack([r[f"cumul_{self.layer}"] for r in reps])

    def fit(self, reps, y):
        """Filter optional outliers, scale features to [-1, 1], tune (C, gamma), and fit the RBF SVM.

        Args:
            reps: Training visit representation dicts.
            y: Training site labels.

        Returns:
            Self.
        """
        X = self._X(reps)
        y = np.asarray(y)
        if self.iqr:  # Keep visits inside [Q1 - 1.5*IQR, Q3 + 1.5*IQR] on incoming bytes S_in (col 2).
            keep = np.ones(len(y), bool)
            for c in np.unique(y):
                m = np.where(y == c)[0]
                q1, q3 = np.percentile(X[m, 2], [25, 75])
                keep[m] = (X[m, 2] > q1 - 1.5 * (q3 - q1)) & (X[m, 2] < q3 + 1.5 * (q3 - q1)) | (q3 == q1)
            X, y = X[keep], y[keep]
            self.removed = int((~keep).sum())
        self.scaler = MinMaxScaler(feature_range=(-1, 1)).fit(X)
        Xs = self.scaler.transform(X)
        rng = np.random.RandomState(SEED)
        classes = np.unique(y)
        # subsample grid_sites classes for 10-fold CV so LibSVM grid search finishes in reasonable time
        sub = np.isin(y, rng.choice(classes, min(self.grid_sites, len(classes)), replace=False))
        folds = int(min(10, np.unique(y[sub], return_counts=True)[1].min()))  # 10-fold, or fewer if a site has < 10 visits
        grid = GridSearchCV(SVC(kernel="rbf"), {"C": [2.0 ** e for e in (11, 13, 15, 17)],
                                                "gamma": [2.0 ** e for e in (-3, -1, 1, 3)]},
                            cv=StratifiedKFold(max(2, folds), shuffle=True, random_state=SEED), n_jobs=JOBS)
        grid.fit(Xs[sub], y[sub])
        self.params = grid.best_params_
        self.svm = SVC(kernel="rbf", **self.params).fit(Xs, y)
        self.dims = X.shape[1]
        return self

    def predict(self, reps):
        """Predict labels in parallel chunks via fork to avoid pickling the large LibSVM model.

        Args:
            reps: Test visit representation dicts.

        Returns:
            1D array of predicted site labels.
        """
        Xs = self.scaler.transform(self._X(reps))
        chunks = np.array_split(np.arange(len(Xs)), max(1, JOBS * 4))
        if JOBS == 1:
            return self.svm.predict(Xs)
        global _SVM
        _SVM = (self.svm, Xs)
        with get_context("fork").Pool(JOBS) as pool:
            parts = pool.map(_svm_predict, chunks)
        return np.concatenate(parts)

    def describe(self):
        """Summarize fitted CUMUL parameters for logging.

        Returns:
            Human-readable summary string.
        """
        return f"layer={self.layer}, C={self.params['C']:g}, gamma={self.params['gamma']:g}, IQR outliers removed={getattr(self, 'removed', 0)}"


_SVM = None


def _svm_predict(idx):
    """Worker callback evaluating the shared SVM on slice idx.

    Args:
        idx: Array of test sample indices.

    Returns:
        Predicted labels for Xs[idx].
    """
    svm, Xs = _SVM
    return svm.predict(Xs[idx])


class FineWP:
    """Shen et al. (IEEE TIFS 2021) FineWP attack using block, U0 sequence, and Gini-selected statistical features.

    Attributes:
        name: Attack identifier string.
        threshold: Minimum Gini importance for keeping a statistical feature.
        n_trees: Number of trees in the random forest classifier.
    """
    name = "FineWP"

    def __init__(self, threshold=0.04, n_trees=int(os.environ.get("FINEWP_TREES", 100))):
        """Configure FineWP parameters.

        Args:
            threshold: Minimum Gini importance required to retain a statistical feature.
            n_trees: Number of random forest trees.
        """
        self.threshold = threshold
        self.n_trees = n_trees

    def _top_blocks(self, blocks):
        """Select the K largest uplink blocks (ties broken by position), then re-sort by position.

        Args:
            blocks: List of (start, end, u0_value, packet_count) tuples.

        Returns:
            Sorted list of up to K block tuples.
        """
        top = sorted(blocks, key=lambda b: (-b[3], b[0]))[:self.K]
        return sorted(top)

    def fit(self, reps, y):
        """Learn K, sequence window [b, d], and Gini-filtered stats strictly from training visits.

        Args:
            reps: Training visit representation dicts.
            y: Training site labels.

        Returns:
            Self.
        """
        counts = [len(r["finewp"]["blocks"]) for r in reps if r["finewp"]["blocks"]]
        # K is the modal number of uplink-only blocks among training visits that actually contain blocks.
        self.K = Counter(counts).most_common(1)[0][0] if counts else 1
        s1, ek = [], []
        for r in reps:
            top = self._top_blocks(r["finewp"]["blocks"])
            if top:
                s1.append(top[0][0])
                ek.append(top[-1][1])
        self.b = int(round(np.mean(s1))) if s1 else R.FINEWP_RANGE[0]
        self.d = int(round(np.mean(ek))) if ek else R.FINEWP_RANGE[1]
        stats = np.nan_to_num(np.stack([r["finewp"]["stats"] for r in reps]), nan=-1.0)
        # score all 54 statistical features using a 100-tree forest on the training set
        _, _, imp = forest(stats, y, n_trees=100, seed=SEED)
        self.cs = imp
        self.stats_kept = [i for i in np.argsort(-imp) if imp[i] > self.threshold] or [int(np.argmax(imp))]
        X = self._X(reps)
        self.dims = X.shape[1]
        self.X, self.y = X, np.asarray(y)
        return self

    def _X(self, reps):
        """Assemble [n_blocks, K*(s,e,a), U0[b..d], kept_stats] feature matrix.

        Args:
            reps: List of per-visit representation dicts.

        Returns:
            2D float64 NumPy feature matrix.
        """
        rows = []
        for r in reps:
            f = r["finewp"]
            top = self._top_blocks(f["blocks"])
            bf = [x for blk in top for x in blk[:3]] + [-1] * 3 * (self.K - len(top))
            u0 = f["u0"]
            sf = [int(u0[i - 1]) if i - 1 < len(u0) else f["u0_last"] for i in range(self.b, self.d + 1)]
            st = np.nan_to_num(f["stats"][self.stats_kept], nan=-1.0).tolist()
            rows.append([len(f["blocks"])] + bf + sf + st)
        return np.array(rows, np.float64)

    def predict(self, reps):
        """Train and evaluate the streaming RF on the fitted training matrix and test representations.

        Args:
            reps: Test visit representation dicts.

        Returns:
            1D array of predicted site labels.
        """
        classes, (p,), _ = forest(self.X, self.y, [self._X(reps)], n_trees=self.n_trees, seed=SEED)
        return _predict_classes(classes, p)

    def describe(self):
        """Summarize learned FineWP parameters for logging.

        Returns:
            Human-readable summary string.
        """
        names = [R.FINEWP_STATS[i] for i in self.stats_kept]
        return f"K={self.K}, sequence features U0[{self.b}..{self.d}], statistical features {names}, {self.dims} features"


class HolmesWatson:
    """Cheng et al. (WWW 2025) H123 fingerprints with WATSON 1-NN classification.

    Attributes:
        name: Attack identifier string.
        refs: Maximum reference samples kept per site (0 keeps all training visits).
    """
    name = "HolmesWatson"

    def __init__(self, refs=int(os.environ.get("WATSON_REFS", 0))):
        """Configure Holmes & Watson reference sampling.

        Args:
            refs: Number of random reference visits to keep per site (0 keeps all).
        """
        self.refs = refs

    def fit(self, reps, y):
        """Store non-empty training H123 fingerprints (optionally subsampled per class).

        Args:
            reps: Training visit representation dicts.
            y: Training site labels.

        Returns:
            Self.
        """
        y = np.asarray(y)
        keep = np.array([bool(r["h123"][0]) for r in reps])
        if self.refs:
            rng = np.random.RandomState(SEED)
            sel = np.zeros(len(y), bool)
            for c in np.unique(y):
                m = np.where((y == c) & keep)[0]
                sel[rng.choice(m, min(self.refs, len(m)), replace=False)] = True
            keep &= sel
        self.n_refs = int(keep.sum())
        self.model = Watson().fit([reps[i]["h123"] for i in np.where(keep)[0]], y[keep])
        self.dims = "3 x 50"
        return self

    def predict(self, reps):
        """Classify test visits in parallel via fork using the fitted Watson 1-NN model.

        Args:
            reps: Test visit representation dicts.

        Returns:
            1D array of predicted site labels.
        """
        fps = [r["h123"] for r in reps]
        global _WATSON
        _WATSON = (self.model, fps)
        chunks = np.array_split(np.arange(len(fps)), max(1, JOBS * 8))
        if JOBS == 1:
            return self.model.predict(fps)
        with get_context("fork").Pool(JOBS) as pool:
            parts = pool.map(_watson_predict, chunks)
        return np.concatenate(parts)

    def describe(self):
        """Summarize number of stored reference fingerprints for logging.

        Returns:
            Human-readable summary string.
        """
        return f"{self.n_refs} reference fingerprints"


_WATSON = None


def _watson_predict(idx):
    """Worker callback evaluating the shared Watson model on slice idx.

    Args:
        idx: Array of test fingerprint indices.

    Returns:
        Predicted labels for the indexed subset of fps.
    """
    model, fps = _WATSON
    return model.predict([fps[i] for i in idx])


ATTACKS = {a.name: a for a in (CUMUL, FineWP, HolmesWatson)}
