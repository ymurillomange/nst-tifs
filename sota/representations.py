"""Per-visit representations for CUMUL, FineWP, and HOLMES computed from the shared trace (sota/parse.py).

ECH emulation (SOTA_ECH=1, default) drops client handshake records (TLS type 22) and their packets from CUMUL and
FineWP so ClientHello SNI lengths do not leak. SOTA_ECH=0 keeps them.
"""
import os
import warnings

import numpy as np
from scipy.stats import kurtosis, skew

from . import holmes

ECH = os.environ.get("SOTA_ECH", "1") == "1"
VERSION = "ech" if ECH else "plain"  # cache subdirectory differs by ECH setting
N_CUMUL = 100
FINEWP_RANGE = (20, 100)
FINEWP_MIN_BLOCK = 4
FINEWP_KEEP_U0 = 160  # U0 prefix stored per visit (sequence features sit in packets 1-100).
REP_FORMAT = 2  # cache format version


# CUMUL feature extractor
def cumul(sizes, n=N_CUMUL):
    """Compute CUMUL packet-count/byte totals and n cumulative trace interpolants.

    Args:
        sizes: Sequence of signed sizes (+ incoming, - outgoing).
        n: Number of equidistant interpolation samples after the origin.

    Returns:
        1D float64 NumPy array [N_in, N_out, S_in, S_out, C_1..C_n].
    """
    p = np.asarray(sizes, np.float64)
    inc, out = p[p > 0], -p[p < 0]
    head = [len(inc), len(out), inc.sum(), out.sum()]
    if len(p) == 0:
        return np.array(head + [0.0] * n)
    a = np.concatenate([[0.0], np.cumsum(np.abs(p))])
    c = np.concatenate([[0.0], np.cumsum(p)])
    return np.array(head + list(np.interp(np.linspace(0, a[-1], n + 1)[1:], a, c)))


def client_hello(tr):
    """Identify client TLS handshake records (ClientHello) and their carrying packets for ECH stripping.

    Args:
        tr: Parsed Trace object.

    Returns:
        Tuple (packet_mask, record_mask) of boolean NumPy arrays.
    """
    recs = tr.rec_out & (tr.rec_type == 22)
    pkts = np.zeros(len(tr), bool)
    for f, a, b in zip(tr.rec_flow[recs], tr.rec_start[recs], tr.rec_end[recs]):
        span = np.arange(a, b + 1)
        pkts[span[(tr.flow[span] == f) & tr.out[span]]] = True
    return pkts, recs


def cumul_tcp(tr, drop):
    """Extract CUMUL features on payload-carrying TCP/UDP packets (pure ACKs omitted).

    Args:
        tr: Parsed Trace object.
        drop: Boolean packet mask of client handshake packets to exclude.

    Returns:
        104-element float64 CUMUL vector.
    """
    keep = (tr.pl > 0) & ~drop
    return cumul(np.where(tr.out[keep], -1, 1) * tr.ip_len[keep])


def cumul_tls(tr, rdrop):
    """Extract CUMUL features on reassembled TLS records ordered by start packet (+5 B record header).

    Args:
        tr: Parsed Trace object.
        rdrop: Boolean record mask of client handshake records to exclude.

    Returns:
        104-element float64 CUMUL vector.
    """
    idx = np.where(~rdrop)[0]
    order = idx[np.argsort(tr.rec_start[idx], kind="stable")]
    return cumul(np.where(tr.rec_out[order], -1, 1) * (tr.rec_len[order] + 5))


# compute FineWP directional statistics and uplink blocks
def _series_stats(x):
    """Compute 18 summary statistics for a packet-length series.

    Args:
        x: 1D array of packet lengths for one direction (or combined).

    Returns:
        List of 18 scalars: min, max, mean, MAD, std, var, skew, kurt, deciles 10..90, and length.
    """
    x = np.asarray(x, np.float64)
    if len(x) == 0:
        return [np.nan] * 17 + [0]
    med = np.median(x)
    with warnings.catch_warnings():  # constant series yield NaN skew/kurtosis
        warnings.simplefilter("ignore", RuntimeWarning)
        sk, ku = (skew(x), kurtosis(x)) if len(x) > 2 else (0.0, 0.0)
    return [x.min(), x.max(), x.mean(), np.median(np.abs(x - med)), x.std(ddof=1) if len(x) > 1 else 0.0,
            x.var(ddof=1) if len(x) > 1 else 0.0, sk, ku,
            *np.percentile(x, np.arange(10, 100, 10)), len(x)]


FINEWP_STATS = [f"{s}{k}" for s in "uda" for k in
                ["min", "max", "mean", "mad", "std", "var", "skew", "kurt", *[f"per{i}" for i in range(1, 10)], "len"]]


def finewp(tr, drop):
    """Extract FineWP U0 cumulative downlink series, >=4-packet uplink blocks in [20..100], and 54 stats.

    Args:
        tr: Parsed Trace object.
        drop: Boolean packet mask of client handshake packets to exclude.

    Returns:
        Dictionary containing 'u0', 'u0_last', 'blocks', and 'stats'.
    """
    lengths = tr.ip_len[~drop].astype(np.int64)
    up = tr.out[~drop]
    u0 = np.cumsum(np.where(up, 0, lengths))
    lo, hi = FINEWP_RANGE
    blocks = []
    i = lo - 1  # 0-based scan over packets lo..hi (1-based)
    n = min(hi, len(up))
    while i < n:
        if up[i]:
            j = i
            while j + 1 < n and up[j + 1]:
                j += 1
            if j - i + 1 >= FINEWP_MIN_BLOCK:
                blocks.append((i + 1, j + 1, int(u0[i]), j - i + 1))  # (s, e, a, count), 1-based
            i = j + 1
        else:
            i += 1
    stats = _series_stats(lengths[up]) + _series_stats(lengths[~up]) + _series_stats(lengths)
    return {"u0": u0[:FINEWP_KEEP_U0].astype(np.int64), "u0_last": int(u0[-1]) if len(u0) else 0,
            "blocks": blocks, "stats": np.array(stats, np.float64)}


# combined per-visit representation builder
def all_representations(tr):
    """Compute and bundle all per-visit attack representations for a parsed Trace.

    Args:
        tr: Parsed Trace object.

    Returns:
        Dictionary storing CUMUL vectors, FineWP features, H123 fingerprint, and metadata.
    """
    nums, versions = holmes.h123(tr)
    # Strip client handshake records/packets when emulating ECH so ClientHello lengths never leak plaintext SNI length.
    drop, rdrop = client_hello(tr) if ECH else (np.zeros(len(tr), bool), np.zeros(len(tr.rec_len), bool))
    return {"n_packets": len(tr), "n_flows": len(tr.flows), "n_records": len(tr.rec_len), "ech": ECH,
            "cumul_tcp": cumul_tcp(tr, drop), "cumul_tls": cumul_tls(tr, rdrop), "finewp": finewp(tr, drop),
            "h123": (nums, versions), "format": REP_FORMAT}
