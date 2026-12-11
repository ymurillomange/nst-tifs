"""Random forest and bag-of-signatures helpers for website fingerprinting."""
import gc
import time

import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.tree import DecisionTreeClassifier

SEED = 42
N_TREES = 10


def bag_vectorizer(train_bags):
    """Fit a count vectorizer over space-separated signature or IP tokens.

    Args:
        train_bags: Iterable of space-separated token strings from the training set.

    Returns:
        Fitted CountVectorizer treating every whitespace-delimited token as a feature.
    """
    # keep exact case and punctuation so tokens like NO_NST or IPv6 addresses stay intact
    return CountVectorizer(token_pattern=r"\S+", lowercase=False).fit(train_bags)


def bag_matrices(df, train_idx, test_idx, columns):
    """Build sparse count matrices for one or more bag columns fitted on the training rows.

    Args:
        df: Visit DataFrame containing the specified bag columns.
        train_idx: Row indices for the training split.
        test_idx: Row indices for the test split.
        columns: List of bag column names to vectorize and concatenate horizontally.

    Returns:
        Tuple (X_train, X_test) of CSR sparse matrices.
    """
    vs = [bag_vectorizer(df.iloc[train_idx][c]) for c in columns]
    tr = hstack([v.transform(df.iloc[train_idx][c]) for v, c in zip(vs, columns)]).tocsr()
    te = hstack([v.transform(df.iloc[test_idx][c]) for v, c in zip(vs, columns)]).tocsr()
    return tr, te


def random_forest_proba(X_train, y_train, X_tests, n_trees=N_TREES, seed=SEED, max_depth=None, timing=None):
    """Train a streaming random forest one tree at a time and return averaged test probabilities.

    Equivalent to scikit-learn's RandomForestClassifier(max_features='sqrt') while discarding each
    tree after prediction to keep memory bounded for ~1,700 classes.

    Args:
        X_train: Sparse or dense training feature matrix.
        y_train: Array of training class labels.
        X_tests: Sequence of test feature matrices to evaluate.
        n_trees: Number of bootstrap decision trees to train.
        seed: Random seed controlling bootstrap sampling and tree splits.
        max_depth: Optional maximum tree depth passed to DecisionTreeClassifier.
        timing: Optional dict to which elapsed 'train' and 'predict' seconds are accumulated.

    Returns:
        Tuple (classes, probas) where classes is the sorted unique class array and probas is a
        list of float32 probability matrices corresponding to X_tests.
    """
    y_train = np.asarray(y_train)
    classes = np.unique(y_train)
    pos = {c: i for i, c in enumerate(classes)}
    rng = np.random.RandomState(seed)
    n = X_train.shape[0]
    acc = [np.zeros((X.shape[0], len(classes)), dtype=np.float32) for X in X_tests]
    for _ in range(n_trees):
        # draw a bootstrap sample with replacement of size n
        idx = rng.randint(0, n, n)
        tree = DecisionTreeClassifier(max_features="sqrt", max_depth=max_depth, random_state=rng.randint(2**31 - 1))
        t0 = time.perf_counter()
        tree.fit(X_train[idx], y_train[idx])
        t1 = time.perf_counter()
        # A bootstrap sample might happen to miss a rare class, so map tree.classes_ back to the full class array.
        cols = np.array([pos[c] for c in tree.classes_])
        for a, X in zip(acc, X_tests):
            # predict in chunks of 20k visits to cap temporary dense probability buffers
            for i0 in range(0, X.shape[0], 20000):
                a[i0:i0 + 20000, cols] += tree.predict_proba(X[i0:i0 + 20000]).astype(np.float32)
        if timing is not None:
            timing["train"] = timing.get("train", 0.0) + t1 - t0
            timing["predict"] = timing.get("predict", 0.0) + time.perf_counter() - t1
        # free each tree immediately before allocating the next one
        del tree
        gc.collect()
    return classes, [a / n_trees for a in acc]


def random_forest_predict(X_train, y_train, X_test, n_trees=N_TREES, seed=SEED, max_depth=None, timing=None):
    """Train the same streaming random forest and return argmax predictions via sparse leaf accumulation.

    Args:
        X_train: Sparse or dense training feature matrix.
        y_train: Array of training class labels.
        X_test: Test feature matrix to classify.
        n_trees: Number of bootstrap decision trees to train.
        seed: Random seed controlling bootstrap sampling and tree splits.
        max_depth: Optional maximum tree depth passed to DecisionTreeClassifier.
        timing: Optional dict to which elapsed 'train' and 'predict' seconds are accumulated.

    Returns:
        NumPy array of predicted class labels for X_test.
    """
    from scipy.sparse import csr_matrix
    y_train = np.asarray(y_train)
    classes = np.unique(y_train)
    pos = {c: i for i, c in enumerate(classes)}
    rng = np.random.RandomState(seed)
    n = X_train.shape[0]
    m = X_test.shape[0]
    K = len(classes)
    acc = csr_matrix((m, K), dtype=np.float32)
    for _ in range(n_trees):
        idx = rng.randint(0, n, n)
        tree = DecisionTreeClassifier(max_features="sqrt", max_depth=max_depth, random_state=rng.randint(2**31 - 1))
        t0 = time.perf_counter()
        tree.fit(X_train[idx], y_train[idx])
        t1 = time.perf_counter()
        value = tree.tree_.value[:, 0, :]
        # Accumulate probabilities straight from leaf counts on sparse matrices to avoid blowing up RAM with dense copies.
        value = value / value.sum(1, keepdims=True)
        cols = np.array([pos[c] for c in tree.classes_])
        leaf_proba = csr_matrix(value.astype(np.float32))
        leaf_proba = csr_matrix((leaf_proba.data, cols[leaf_proba.indices], leaf_proba.indptr), shape=(len(value), K))
        acc = acc + leaf_proba[tree.apply(X_test)]
        if timing is not None:
            timing["train"] = timing.get("train", 0.0) + t1 - t0
            timing["predict"] = timing.get("predict", 0.0) + time.perf_counter() - t1
        del tree
        gc.collect()
    t0 = time.perf_counter()
    # canonicalize sparse indices so argmax breaks ties consistently with dense arrays
    acc.sum_duplicates()
    acc.sort_indices()
    pred = classes[np.asarray(acc.argmax(axis=1)).ravel()]
    if timing is not None:
        timing["predict"] = timing.get("predict", 0.0) + time.perf_counter() - t0
    return pred


def rf_accuracy(X_train, y_train, X_test, y_test, **kw):
    """Train a streaming random forest and compute top-1 classification accuracy.

    Args:
        X_train: Training feature matrix.
        y_train: Training class labels.
        X_test: Test feature matrix.
        y_test: Ground-truth test class labels.
        **kw: Additional keyword arguments forwarded to random_forest_proba().

    Returns:
        Classification accuracy on X_test as a float in [0.0, 1.0].
    """
    classes, (p,) = random_forest_proba(X_train, y_train, [X_test], **kw)
    return float((classes[p.argmax(1)] == np.asarray(y_test)).mean())
