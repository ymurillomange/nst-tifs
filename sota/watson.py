"""WATSON (Cheng et al., WWW 2025): 1-NN classifier over H123 fingerprints.

Combines 0.5 * sorted Wasserstein + 0.5 * LCSS (epsilon = 0.24, L = 50 flows) with a +-20% resource-count
band-pass filter. Falls back to all references if the band is empty, and returns None if the target has no resources.
H1_IN_WASSERSTEIN = False matches the reference WATSON code (which checks for 'http/1.1' while H123 emits 'h1');
setting it to True includes HTTP/1 flows in the Wasserstein term as written in Eq. (1).
"""
import math

import numba
import numpy as np

L_MAX = 50
EPSILON = 0.24
WEIGHT = 0.5
H1_IN_WASSERSTEIN = False


def _row(version, h1_in_wasserstein):
    """Map protocol label to row index (0=HTTP/1, 1=HTTP/2, 2=HTTP/3; -1 skips).

    Args:
        version: HTTP version string ('h1', 'http/1.1', 'h2', or 'h3').
        h1_in_wasserstein: Whether 'h1' entries enter row 0 of the Wasserstein matrix.

    Returns:
        Row index in {0, 1, 2}, or -1 to omit.
    """
    if version == "h1":
        return 0 if h1_in_wasserstein else -1
    return {"http/1.1": 0, "h2": 1, "h3": 2}.get(version, -1)


def sorted_matrix(nums, versions, L=L_MAX, h1_in_wasserstein=H1_IN_WASSERSTEIN):
    """Build the 3 x L sorted, left-zero-padded resource matrix used by the Wasserstein term.

    Args:
        nums: Per-flow resource counts.
        versions: Per-flow HTTP version labels.
        L: Number of flow columns to pad/truncate to.
        h1_in_wasserstein: Whether 'h1' flows enter row 0.

    Returns:
        Float64 NumPy array of shape (3, L).
    """
    m = np.zeros((3, L), np.float64)
    nums, versions = np.asarray(nums[:L], np.float64), versions[:L]
    for v in range(3):
        x = np.sort(np.array([n for n, ver in zip(nums, versions) if _row(ver, h1_in_wasserstein) == v], np.float64))
        if len(x):
            m[v, L - len(x):] = x
    return m


@numba.njit(cache=True)
def _lcss_one(a, b, T):
    """Longest common subsequence between resource sequences a and b within relative tolerance T.

    Args:
        a: 1D float64 resource sequence for the target.
        b: 1D float64 resource sequence for a reference sample.
        T: Relative tolerance threshold epsilon.

    Returns:
        Tuple (matched_resource_sum, matched_count) from DP backtracking.
    """
    la, lb = len(a), len(b)
    dp = np.zeros((la + 1, lb + 1), np.int32)
    for i in range(la):
        for j in range(lb):
            if abs(a[i] - b[j]) <= max(a[i], b[j]) * T:
                dp[i + 1, j + 1] = dp[i, j] + 1
            else:
                dp[i + 1, j + 1] = max(dp[i, j + 1], dp[i + 1, j])
    # Backtrack through the DP table to recover both matched resource sum s and match count n.
    s, n = 0.0, 0
    i, j = la, lb
    while i > 0 and j > 0:
        x, y = a[i - 1], b[j - 1]
        if abs(x - y) <= max(x, y) * T and dp[i, j] == dp[i - 1, j - 1] + 1:
            s += x
            n += 1
            i -= 1
            j -= 1
        elif dp[i - 1, j] > dp[i, j - 1]:
            i -= 1
        else:
            j -= 1
    return s, n


@numba.njit(cache=True)
def lcss_batch(a, flat, offsets, cand, T):
    """Compute WATSON LCSS distance from target a to each candidate slice in flat/offsets.

    Args:
        a: 1D float64 target resource sequence.
        flat: Concatenated reference resource sequences.
        offsets: CSR-style start/end offsets into flat.
        cand: Array of candidate reference indices to score.
        T: Relative tolerance threshold epsilon.

    Returns:
        1D float64 array of LCSS distances for cand.
    """
    total_a, la = a.sum(), len(a)
    out = np.empty(len(cand), np.float64)
    for k in range(len(cand)):
        c = cand[k]
        b = flat[offsets[c]:offsets[c + 1]]
        s, n = _lcss_one(a, b, T)
        bias = max(0.0, 1.0 - abs(total_a - b.sum()) / total_a)
        len_sim = min(la, len(b)) / max(la, len(b))
        out[k] = 1.0 - (s / total_a * bias + n / la * len_sim) / 2.0
    return out


class Watson:
    """1-NN classifier combining sorted Wasserstein and LCSS distances over H123 fingerprints.

    Attributes:
        L: Maximum flow sequence length.
        eps: LCSS relative tolerance threshold.
        w: Weight of the Wasserstein distance term.
        distance: Distance mode ('watson', 'wasserstein', or 'lcss').
        h1: Whether 'h1' flows are included in the Wasserstein matrix.
    """

    def __init__(self, L=L_MAX, epsilon=EPSILON, weight=WEIGHT, distance="watson", h1_in_wasserstein=H1_IN_WASSERSTEIN):
        """Initialize WATSON distance and sequence hyperparameters.

        Args:
            L: Maximum number of flows per visit.
            epsilon: Relative match tolerance for LCSS.
            weight: Mixing weight between Wasserstein and LCSS in [0, 1].
            distance: Distance metric variant ('watson', 'wasserstein', or 'lcss').
            h1_in_wasserstein: Whether 'h1' labels count in row 0 of sorted_matrix().
        """
        self.L = L
        self.eps = epsilon
        self.w = weight
        self.distance = distance
        self.h1 = h1_in_wasserstein

    def fit(self, fingerprints, labels):
        """Index reference (resource_counts, versions) fingerprints in flat CSR-like layout for numba.

        Args:
            fingerprints: Sequence of (nums, versions) H123 tuples.
            labels: Sequence of class labels parallel to fingerprints.

        Returns:
            Self.
        """
        self.labels = np.asarray(labels)
        seqs = [np.asarray(n[:self.L], np.float64) for n, _ in fingerprints]
        self.offsets = np.zeros(len(seqs) + 1, np.int64)
        self.offsets[1:] = np.cumsum([len(s) for s in seqs])
        self.flat = np.concatenate(seqs) if seqs else np.zeros(0)
        self.totals = np.array([s.sum() for s in seqs])
        self.mats = np.stack([sorted_matrix(n, v, self.L, self.h1) for n, v in fingerprints]).reshape(len(seqs), -1)
        return self

    def distances(self, nums, versions):
        """Compute distances from one target to candidate references within +-20% total resource count.

        Args:
            nums: Target per-flow resource counts.
            versions: Target per-flow HTTP version labels.

        Returns:
            Tuple (candidate_indices, distances_array).
        """
        a = np.asarray(nums[:self.L], np.float64)
        total = a.sum()
        up, down = total + math.ceil(total * 0.2), total - math.ceil(total * 0.2)
        cand = np.where((self.totals >= down) & (self.totals <= up))[0]
        if len(cand) == 0:
            # fall back to all references if the +-20% band is empty
            cand = np.arange(len(self.totals))
        d = np.zeros(len(cand))
        if self.distance in ("watson", "wasserstein"):
            wass = np.abs(self.mats[cand] - sorted_matrix(nums, versions, self.L, self.h1).ravel()).sum(1) / total / 3
            d += wass if self.distance == "wasserstein" else self.w * wass
        if self.distance in ("watson", "lcss"):
            lc = lcss_batch(a, self.flat, self.offsets, cand, self.eps)
            d += lc if self.distance == "lcss" else (1 - self.w) * lc
        return cand, d

    def predict_one(self, nums, versions):
        """Return nearest reference label, or None if the target carries no resources.

        Args:
            nums: Target per-flow resource counts.
            versions: Target per-flow HTTP version labels.

        Returns:
            Predicted label, or None if the target has zero resources.
        """
        if not nums or sum(nums[:self.L]) == 0:
            return None
        cand, d = self.distances(nums, versions)
        return self.labels[cand[np.argmin(d)]]

    def predict(self, fingerprints):
        """Predict labels for a sequence of H123 fingerprints.

        Args:
            fingerprints: Sequence of (nums, versions) tuples.

        Returns:
            Object NumPy array of predicted labels.
        """
        return np.array([self.predict_one(n, v) for n, v in fingerprints], dtype=object)
