#!/usr/bin/env python3
"""Anonymity-set reduction under ECH across Deep and Wide (Fig. 6, Section VII-C).

Computes connection-weighted anonymity set sizes A_F(a, s) (Eqs. 10-11) per IP and /24 prefix, and writes
results/figures/fig_anonset.pdf and results/sec07_anonymity_set.{txt,json}.
"""
import os
import sys

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import config, data, plotting
from nstlib.frontends import is_cloudflare
from nstlib.plotting import plt
from nstlib.report import Report

R = Report("sec07_anonymity_set")


def servers(conns, key, fingerprints):
    """Aggregate connections into (address, server_name) servers with modal fingerprints and anonymity set sizes.

    Args:
        conns: Connection DataFrame containing key, server_name, and fingerprint columns.
        key: Grouping column ('dst_ip' or 'p24').
        fingerprints: List of fingerprint column names to aggregate via mode.

    Returns:
        DataFrame with one row per (key, server_name), connection count n, and A_addr / A_<fp> columns.
    """
    agg = {f: (f, data.mode) for f in fingerprints}
    srv = conns.groupby([key, "server_name"]).agg(n=("server_name", "size"), **agg).reset_index()
    srv["A_addr"] = srv.groupby(key).server_name.transform("nunique")
    for f in fingerprints:
        srv[f"A_{f}"] = srv.groupby([key, f]).server_name.transform("nunique")
    return srv


def weighted(sh, col):
    """Repeat each server's anonymity-set size by its connection count n.

    Args:
        sh: Shared-server DataFrame containing n and col.
        col: Name of the anonymity-set column.

    Returns:
        NumPy array representing the connection-weighted distribution.
    """
    return np.repeat(sh[col].values, sh.n.values)


def summary(sh, col, label):
    """Log weighted median, singleton share, <=2 share, and unweighted per-server median.

    Args:
        sh: Shared-server DataFrame.
        col: Anonymity-set column name.
        label: Display label for the log line.

    Returns:
        Tuple (weighted_median, unique_pct).
    """
    w = weighted(sh, col)
    R(f"   {label:22s} weighted median={np.median(w):g} | unique={100 * (w == 1).mean():.1f}% | "
      f"<=2: {100 * (w <= 2).mean():.1f}% | per-server median={sh[col].median():g}")
    return float(np.median(w)), float(100 * (w == 1).mean())


# compute Deep anonymity sets per IP address and per /24 prefix
ja = data.load_deep_ja4s()
ja = ja.assign(p24=data.prefix24(ja.dst_ip))
entity = data.load_deep(["server_name", "entity"]).drop_duplicates("server_name").set_index("server_name").entity
curves = {}
for key, name, plural in [("dst_ip", "IP address", "IP addresses"), ("p24", "/24 prefix", "/24 prefixes")]:
    srv = servers(ja, key, ["ja4s", "ja4s_nst"])
    # restrict anonymity-set evaluation to shared addresses hosting >1 server name
    sh = srv[srv.A_addr > 1]
    R(f"Deep, per {name}: {len(srv):,} servers, {len(sh):,} on shared {plural} ({100 * len(sh) / len(srv):.1f}%)")
    for col, label in [("A_addr", name + " only"), ("A_ja4s", "+ JA4S"), ("A_ja4s_nst", "+ JA4S_NST")]:
        med, uniq = summary(sh, col, label)
        R.value(f"{key}_{col}_median", med)
        R.value(f"{key}_{col}_unique_pct", uniq)
        curves[(key, col)] = np.sort(weighted(sh, col))
    R(f"   servers whose set shrinks with JA4S_NST over JA4S: {100 * (sh.A_ja4s_nst < sh.A_ja4s).mean():.1f}%")
    g = srv.groupby(key).agg(names=("server_name", "nunique"), ja4s=("ja4s", "nunique"), nst=("ja4s_nst", "nunique"))
    g = g[g.names > 1]
    R(f"   shared {plural}: {len(g):,} | with a single JA4S: {(g.ja4s == 1).sum():,} | of them split by JA4S_NST: "
      f"{((g.ja4s == 1) & (g.nst > 1)).sum():,}")

# Compute frontend-specific breakdowns for Google and Cloudflare.
srv = servers(ja, "dst_ip", ["ja4s", "ja4s_nst", "signature"])
srv["entity"] = srv.server_name.map(entity)
owners = srv.groupby("dst_ip").entity.agg(lambda x: set(x.dropna()))
FRONTENDS = {"Google": set(owners[owners.map(lambda e: "Google" in e)].index),
             "Cloudflare": {ip for ip in srv.dst_ip.unique() if is_cloudflare(ip)}}
for name, ips in FRONTENDS.items():
    s = srv[srv.dst_ip.isin(ips) & (srv.A_addr > 1)]
    several = s.groupby("dst_ip").signature.nunique()
    R(f"{name}: {len(ips):,} addresses | weighted median {np.median(weighted(s, 'A_addr')):g} (IP) -> "
      f"{np.median(weighted(s, 'A_ja4s_nst')):g} (+ JA4S_NST) | unique {100 * (weighted(s, 'A_ja4s_nst') == 1).mean():.1f}% | "
      f"shared addresses with a single signature: {100 * (several == 1).mean():.1f}%")

# compute Wide anonymity sets (Wide has no JA4S, so use the NST signature directly)
if os.path.exists(config.WIDE_CONNECTIONS):
    w = data.drop_failed_visits(data.load_wide(["site_id", "visit", "url", "dst_ip", "server_name", "signature"]))
    ws = servers(w, "dst_ip", ["signature"])
    deep_names = set(ja.server_name)
    for name, sel in [("Wide", np.ones(len(ws), bool)), ("Wide, server names not in Deep", ~ws.server_name.isin(deep_names))]:
        # Keep counting all server names behind the address even when restricting output rows to unseen names.
        sh = ws[sel & (ws.A_addr > 1)]
        R(f"{name}: {sel.sum():,} servers, {len(sh):,} on shared addresses")
        summary(sh, "A_addr", "IP address only")
        summary(sh, "A_signature", "+ NST signature")
else:
    R("Wide: dataset not found, skipped")

# plot Figure 6 (connection-weighted CDFs of anonymity set size)
plt.rcParams.update({"font.size": 7, "axes.labelsize": 7, "axes.titlesize": 7, "xtick.labelsize": 6,
                     "ytick.labelsize": 6, "legend.fontsize": 6, "axes.grid": False})
fig, axs = plt.subplots(1, 2, figsize=(plotting.COLUMN_WIDTH, 1.85), sharey=True)
for ax, key, title, name in [(axs[0], "dst_ip", "(a) Per IP address", "IP address"),
                             (axs[1], "p24", "(b) Per /24 prefix", "/24 prefix")]:
    for col, label, ls, color in [("A_addr", f"{name} only", "-", "0.6"), ("A_ja4s", "+ JA4S", "--", "0.35"),
                                  ("A_ja4s_nst", r"+ JA4S$_\mathrm{NST}$", "-", "black")]:
        c = curves[(key, col)]
        ax.step(c, np.arange(1, len(c) + 1) / len(c), where="post", ls=ls, color=color, label=label, lw=1.1)
    ax.set_xscale("log")
    ax.set_xlabel("Anonymity set size")
    ax.set_title(title, fontsize=7)
    ax.legend(loc="lower right", frameon=False, handlelength=1.6)
axs[0].set_ylabel("Fraction of connections")
fig.tight_layout(pad=0.3, w_pad=0.8)
plotting.save(fig, "fig_anonset.pdf")
R.save()
