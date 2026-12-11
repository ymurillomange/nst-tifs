"""Dataset loaders and basic connection-table helpers.

Files are space-separated text with a '#' header line. Tables are read as strings and cached as .pkl
files next to the source text file to speed up repeated loads.
"""
import glob
import os
import re

import numpy as np
import pandas as pd

from . import config

# one row per HTTP/2 connection over TLS 1.3; multi-valued fields join NST records with '_'
CONNECTION_COLUMNS = [
    "site_id",  # numeric Tranco site index
    "visit",  # visit number (Deep: 1-100; Wide: 1; Long: visit of the day)
    "url",  # visited URL
    "file_id",  # capture identifier
    "conn_id",  # connection identifier inside the capture
    "src_port",  # client source port
    "dst_ip",  # destination IP address
    "server_name",  # TLS SNI (ground truth only, never exposed to any classifier!)
    "cipher_suite",  # 4865: TLS_AES_128_GCM_SHA256, 4866: TLS_AES_256_GCM_SHA384
    "record_indices",  # Server-to-client record indices carrying NST messages.
    "record_lengths",  # wire length of each NST record (header included)
    "nst_lengths",  # handshake length of each NST message
    "signature",  # index_length pairs, or NO_NST
    "base_domain",  # registered domain of server_name
    "entity",  # Domain owner (DuckDuckGo Tracker Radar).
]
JA4S_COLUMNS = ["site_id", "visit", "url", "file_id", "conn_id", "dst_ip", "server_name", "signature", "ja4s", "ja4s_nst"]

# Background browser connections opened by Chrome regardless of which page is visited.
# Excluded when characterizing origin servers or checking whether a visit actually loaded.
BACKGROUND_SNIS = {
    "accounts.google.com", "www.google.com", "android.clients.google.com",
    "optimizationguide-pa.googleapis.com", "content-autofill.googleapis.com",
    "update.googleapis.com", "www.googleapis.com",
}

# visits with only background traffic failed to load over h2 + TLS 1.3 and are dropped, along with sites having < MIN_VALID_VISITS
MIN_VALID_VISITS = 10

# merge Tracker Radar subsidiaries and loose domains into parent organizations
PARENT_ORGANIZATION = {
    "GitHub": "Microsoft", "Blizzard_Entertainment": "Microsoft",
    "minecraft.net": "Microsoft", "minecraft-services.net": "Microsoft",
    "Tenor": "Google", "safety.google": "Google", "googledomains.com": "Google",
    "adsensecustomsearchads.com": "Google", "merchant-center-analytics.goog": "Google",
    "Amazon.com": "Amazon", "paa-reporting-advertising.amazon": "Amazon", "on.aws": "Amazon",
    "live-video.net": "Amazon",
    "adoberesources.net": "Adobe", "adobeaemcloud.com": "Adobe", "hlx.page": "Adobe", "aem.live": "Adobe",
    "Facebook": "Meta", "threads.net": "Meta", "threads.com": "Meta",
    "Salesforce.com": "Salesforce", "Slack": "Salesforce", "slackb.com": "Salesforce",
    "salesforce-scrt.com": "Salesforce", "sfdcdigital.com": "Salesforce",
    "Linode": "Akamai", "lazcdn.com": "Alibaba",
}


def parent_organization(entity):
    """Collapse Tracker Radar subsidiaries and loose domains into their parent organization.

    Args:
        entity: Pandas Series of entity strings.

    Returns:
        Series with mapped entities replaced by their parent organization name.
    """
    return entity.replace(PARENT_ORGANIZATION)


def read_table(path, columns, cache=True):
    """Read a space-separated dataset table as strings, using a .pkl sidecar cache when fresh.

    Args:
        path: Path to the text table file.
        columns: List of column names matching the file layout.
        cache: Whether to read/write a .pkl cache file next to path.

    Returns:
        DataFrame containing all rows with string dtype.
    """
    pkl = path + ".pkl"
    # Reuse the pickle cache only if it's newer than the raw text file (otherwise someone regenerated the table).
    if cache and os.path.exists(pkl) and os.path.getmtime(pkl) >= os.path.getmtime(path):
        return pd.read_pickle(pkl)
    print(f"    reading {path} (the first read is slow; later reads use the .pkl cache)", flush=True)
    df = pd.read_csv(path, sep=" ", comment="#", names=columns, dtype=str)
    if cache:
        try:
            df.to_pickle(pkl)
        except OSError:
            # skip caching silently if the data directory is read-only
            pass
    return df


def normalize_url(url):
    """Extract the bare lowercase host from a URL series for cross-campaign matching.

    Args:
        url: Pandas Series of URL strings.

    Returns:
        Series containing lowercase hostnames without scheme, leading www., or path.
    """
    return (url.str.lower().str.replace(r"^https?://", "", regex=True)
            .str.replace(r"^www\.", "", regex=True).str.split("/").str[0])


# cache of (empty_visits, discarded_sites) for Deep so repeated loads do not recompute it
_VALID = None


def _deep_valid_visits():
    """Identify failed visits and sites with fewer than MIN_VALID_VISITS valid visits in Deep.

    Returns:
        Tuple of (empty, discarded) where empty is a set of (site_id, visit) pairs with zero
        non-background connections and discarded is a set of site_id integers below threshold.
    """
    global _VALID
    if _VALID is None:
        df = read_table(config.DEEP_CONNECTIONS, CONNECTION_COLUMNS)
        # mark connections that belong to the visited page rather than Chrome background services
        own = ~df.server_name.isin(BACKGROUND_SNIS)
        q = own.groupby([df.site_id.astype(int), df.visit.astype(int)]).sum().rename("own").reset_index()
        n_valid = q[q.own > 0].groupby("site_id").size().reindex(q.site_id.unique(), fill_value=0)
        discarded = set(n_valid[n_valid < MIN_VALID_VISITS].index)
        empty = set(zip(q.site_id[q.own == 0], q.visit[q.own == 0]))
        _VALID = (empty, discarded)
    return _VALID


def _drop_failed(df):
    """Filter out failed visits and discarded sites from a Deep connection table.

    Args:
        df: DataFrame with string site_id and visit columns.

    Returns:
        Filtered DataFrame keeping only valid visits of valid sites.
    """
    empty, discarded = _deep_valid_visits()
    s, v = df.site_id.astype(np.int64), df.visit.astype(np.int64)
    # pack (site_id, visit) into one int64 for fast membership testing across ~4M rows
    key = s * 100_000 + v
    bad = key.isin({a * 100_000 + b for a, b in empty}) | s.isin(discarded)
    return df[~bad]


def load_deep(columns=None, exclude_background=False, raw=False):
    """Load the Deep dataset with parent-organization merging and optional filtering.

    Args:
        columns: Optional subset of column names to return.
        exclude_background: If True, drop connections matching BACKGROUND_SNIS.
        raw: If True, keep failed visits and discarded sites instead of filtering them out.

    Returns:
        DataFrame of Deep connections.
    """
    config.require(config.DEEP_CONNECTIONS, "Download the Deep dataset into data/deep/ (see data/README.txt).")
    df = read_table(config.DEEP_CONNECTIONS, CONNECTION_COLUMNS)
    if not raw:
        df = _drop_failed(df)
    if columns is None or "entity" in columns:
        df = df.assign(entity=parent_organization(df.entity))
    if exclude_background:
        df = df[~df.server_name.isin(BACKGROUND_SNIS)]
    return df[columns].copy() if columns else df


def load_deep_ja4s():
    """Load Deep connections annotated with JA4S and JA4S_NST fingerprints.

    Returns:
        DataFrame filtered to the same valid visits as load_deep().
    """
    config.require(config.DEEP_JA4S, "Download the Deep dataset into data/deep/ or run build/ja4s_nst.py.")
    return _drop_failed(read_table(config.DEEP_JA4S, JA4S_COLUMNS))


def load_wide(columns=None):
    """Load the Wide dataset (one visit per site).

    Args:
        columns: Optional subset of column names to return.

    Returns:
        DataFrame of Wide connections (callers filter failed visits when needed).
    """
    config.require(config.WIDE_CONNECTIONS, "Download the Wide dataset into data/wide/ (see data/README.txt).")
    df = read_table(config.WIDE_CONNECTIONS, CONNECTION_COLUMNS)
    return df[columns].copy() if columns else df


def long_excluded_sites():
    """Read the set of Longitudinal site IDs excluded from all analyses.

    Returns:
        Set of integer site_ids listed in data/long/excluded_sites.txt.
    """
    if not os.path.exists(config.LONG_EXCLUDED):
        return set()
    # allow inline # comments inside excluded_sites.txt
    return {int(l.split("#")[0]) for l in open(config.LONG_EXCLUDED) if l.split("#")[0].strip()}


def load_long(path, columns=None):
    """Load one daily file of the Longitudinal campaign without excluded sites.

    Args:
        path: Path to a daily connections_*.txt file.
        columns: Optional subset of column names to return.

    Returns:
        DataFrame of connections for that day.
    """
    df = read_table(path, CONNECTION_COLUMNS)
    df = df[~df.site_id.astype(int).isin(long_excluded_sites())]
    return df[columns].copy() if columns else df


def long_days():
    """List all Longitudinal daily connection files sorted chronologically.

    Returns:
        List of (file_path, pandas.Timestamp) pairs parsed from filenames.

    Raises:
        FileNotFoundError: If no connections_*.txt files exist in LONG_DIR.
    """
    files = sorted(glob.glob(os.path.join(config.LONG_DIR, "connections_*.txt")))
    if not files:
        raise FileNotFoundError(f"No connections_<YYYYMMDD>_d<day>.txt files in {config.LONG_DIR}")
    return [(f, pd.Timestamp(re.search(r"(\d{8})", os.path.basename(f)).group(1))) for f in files]


def drop_failed_visits(df):
    """Remove visits whose connections are all Chrome background traffic.

    Args:
        df: DataFrame with url, visit, and server_name columns.

    Returns:
        Filtered DataFrame containing only visits with at least one own connection.
    """
    own = (~df.server_name.isin(BACKGROUND_SNIS)).groupby([df.url, df.visit]).transform("any")
    return df[own]


def _join_sorted(x):
    """Sort and join a Series of tokens into a single space-separated bag string.

    Args:
        x: Pandas Series of token strings.

    Returns:
        Space-separated sorted token string.
    """
    return " ".join(sorted(x.tolist()))


def visit_bags(df):
    """Aggregate connection rows into per-visit bags of NST signatures and destination IPs.

    Args:
        df: Connection DataFrame with site_id, visit, url, server_name, signature, and dst_ip.

    Returns:
        DataFrame sorted by (site_id, visit) with n_conn, n_own, nst_bag, and ip_bag columns.
    """
    d = df.assign(own=~df.server_name.isin(BACKGROUND_SNIS))
    # Keep background connections in the bags! An on-path observer under ECH cannot filter them out by SNI.
    b = d.groupby(["site_id", "visit", "url"]).agg(
        n_conn=("signature", "count"),
        n_own=("own", "sum"),
        nst_bag=("signature", _join_sorted),
        ip_bag=("dst_ip", _join_sorted),
    ).reset_index()
    b["site_id"] = b.site_id.astype(int)
    b["visit"] = b.visit.astype(int)
    return b.sort_values(["site_id", "visit"]).reset_index(drop=True)


def load_deep_bags():
    """Load per-visit bags for Deep, caching the result in the results folder.

    Returns:
        DataFrame of valid Deep visits with nst_bag and ip_bag columns.
    """
    pkl = config.results_path("cache_deep_bags.pkl")
    if os.path.exists(pkl) and os.path.getmtime(pkl) >= os.path.getmtime(config.DEEP_CONNECTIONS):
        return pd.read_pickle(pkl)
    b = visit_bags(load_deep(["site_id", "visit", "url", "dst_ip", "server_name", "signature"]))
    b = b[b.n_own > 0].reset_index(drop=True)
    b.to_pickle(pkl)
    return b


def entropy_bits(series):
    """Compute empirical Shannon entropy H(X) in bits.

    Args:
        series: Pandas Series of discrete observations.

    Returns:
        Entropy value in bits as a float.
    """
    p = series.value_counts(normalize=True).values
    return float(-(p * np.log2(p)).sum())


def mode(series):
    """Return the most frequent value in a pandas Series.

    Args:
        series: Non-empty pandas Series.

    Returns:
        Most frequent element (ties broken by value_counts order).
    """
    return series.value_counts().index[0]


def prefix24(ip):
    """Map IPv4 addresses to their /24 prefix while leaving IPv6 addresses unchanged.

    Args:
        ip: Pandas Series or array-like of IP address strings.

    Returns:
        NumPy array of /24 prefixes (for IPv4) or full address strings (for IPv6).
    """
    s = ip.astype(str)
    # detect IPv6 by presence of ':' and only truncate dotted IPv4 strings
    return np.where(s.str.contains(":"), s, s.str.rsplit(".", n=1).str[0] + ".0/24")
