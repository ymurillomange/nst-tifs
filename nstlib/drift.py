"""Train on one set of visits and evaluate on later ones (IP rotation and concept drift, Section VIII-D).

Sites are matched by normalized URL. Visit bags include browser background traffic, and a site counts as having
rotated IPs when its IP Jaccard similarity with the reference set falls below 0.5.
"""
import gc

import numpy as np
import pandas as pd

from . import data, models

IP_CHANGE_THRESHOLD = 0.5
# NSTIP stacks the NST and IP count vectors side by side into one feature matrix.
REPRESENTATIONS = {"NST": ["nst"], "IP": ["ips"], "NSTIP": ["nst", "ips"]}


def prepare(conns):
    """Normalize URLs and drop failed visits that only contain background traffic.

    Args:
        conns: Connection DataFrame with url, visit, dst_ip, server_name, and signature.

    Returns:
        Filtered copy of conns with normalized hostnames in url.
    """
    d = conns.copy()
    d["url"] = data.normalize_url(d.url)
    own = ~d.server_name.isin(data.BACKGROUND_SNIS)
    return d[own.groupby([d.url, d.visit]).transform("any")]


def bags(conns):
    """Collapse per-connection rows into one bag of NST signatures and IPs per visit.

    Args:
        conns: Filtered connection DataFrame from prepare().

    Returns:
        DataFrame indexed by (url, visit) with space-separated nst and ips bag columns.
    """
    g = conns.groupby(["url", "visit"])
    return pd.DataFrame({"nst": g.signature.apply(" ".join), "ips": g.dst_ip.apply(" ".join)}).reset_index()


def address_sets(b, col):
    """Collect the set of distinct IP addresses observed per site across its visits.

    Args:
        b: Visit-bag DataFrame with url and col columns.
        col: Name of the column containing space-separated IP tokens.

    Returns:
        Pandas Series mapping each url to a set of IP strings.
    """
    return b.groupby("url")[col].apply(lambda s: set(" ".join(s).split()))


def jaccard(a, b):
    """Compute Jaccard similarity between two sets.

    Args:
        a: First set.
        b: Second set.

    Returns:
        Jaccard similarity in [0.0, 1.0] (two empty sets return 1.0).
    """
    return len(a & b) / len(a | b) if (a or b) else 1.0


def evaluate(reference, tests):
    """Train on reference connections and evaluate NST, IP, and NST+IP on each later test set.

    Args:
        reference: Connection DataFrame for training.
        tests: List of (label, connections_df) tuples to evaluate without retraining.

    Returns:
        DataFrame with one row per test set reporting overall accuracy as well as accuracy
        on IP-changed sites (Jaccard < 0.5) versus IP-stable sites.
    """
    ref = bags(prepare(reference))
    tests = [(label, bags(prepare(c))) for label, c in tests]
    # keep only sites that appeared in the reference training set
    tests = [(label, b[b.url.isin(set(ref.url))].reset_index(drop=True)) for label, b in tests]
    preds = {}
    for rep, cols in REPRESENTATIONS.items():
        # Fit vectorizers strictly on the reference day/block, then transform all later test splits without refitting.
        vecs = [models.bag_vectorizer(ref[c]) for c in cols]
        from scipy.sparse import hstack
        X = hstack([v.transform(ref[c]) for v, c in zip(vecs, cols)]).tocsr()
        Xt = [hstack([v.transform(b[c]) for v, c in zip(vecs, cols)]).tocsr() for _, b in tests]
        classes, probas = models.random_forest_proba(X, ref.url.values, Xt)
        for (label, _), p in zip(tests, probas):
            preds[(rep, label)] = classes[p.argmax(1)]
        del X, Xt, probas
        gc.collect()
    ref_ips = address_sets(ref, "ips")
    rows = []
    for label, b in tests:
        ips = address_sets(b, "ips")
        # flag sites whose IP pool rotated sufficiently relative to the training block/day
        changed_sites = {u for u in ips.index if jaccard(ref_ips[u], ips[u]) < IP_CHANGE_THRESHOLD}
        changed = b.url.isin(changed_sites).values
        row = dict(test=label, sites=b.url.nunique(), visits=len(b), sites_ip_changed=len(changed_sites))
        for rep in REPRESENTATIONS:
            ok = preds[(rep, label)] == b.url.values
            row[f"acc_{rep}"] = ok.mean()
            row[f"acc_{rep}_ip_changed"] = ok[changed].mean() if changed.any() else np.nan
            row[f"acc_{rep}_ip_kept"] = ok[~changed].mean() if (~changed).any() else np.nan
        row["visits_ip_changed"] = int(changed.sum())
        rows.append(row)
    return pd.DataFrame(rows)
