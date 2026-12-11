#!/usr/bin/env python3
"""Closed-world fingerprinting under CDN address agility (Section VIII-B).

Simulates Cloudflare rotating IPs across a shared pool by collapsing its published IPv4 ranges into one token,
and compares RF accuracy on all sites vs. Cloudflare-hosted sites. Writes results/sec08_address_agility.{txt,csv}.
"""
import os
import sys

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import config, data, models
from nstlib.frontends import is_cloudflare
from nstlib.report import Report

R = Report("sec08_address_agility")
# load Deep visit bags and collect all unique destination IPs
V = data.load_deep_bags()
addresses = pd.Series(sorted({ip for b in V.ip_bag for ip in b.split()}))
cf = set(addresses[addresses.map(is_cloudflare)])
# Collapse every Cloudflare IPv4 into a single shared token so IP bags lose per-tenant granularity behind the CDN.
# We use this to test how much IP-based classifiers degrade once Cloudflare rotates or shares edge IPs more aggressively.
V["ip_agile"] = [" ".join("CLOUDFLARE" if ip in cf else ip for ip in b.split()) for b in V.ip_bag]
# find sites whose non-background connections predominantly hit Cloudflare
own = data.load_deep(["site_id", "dst_ip", "server_name"], exclude_background=True)
share = own.dst_ip.isin(cf).groupby(own.site_id.astype(int)).mean()
cf_sites = set(share[share > 0.5].index)
R(f"addresses of Cloudflare: {len(cf):,} of {len(addresses):,} | own connections to Cloudflare: "
  f"{100 * own.dst_ip.isin(cf).mean():.1f}% | sites with most own connections on Cloudflare: {len(cf_sites)} of {V.site_id.nunique():,}")

# build random and ordered splits matching Table VI
y = V.site_id.values
idx = np.arange(len(V))
tr, te = train_test_split(idx, test_size=0.2, stratify=y, random_state=models.SEED)
SPLITS = {"random": (tr, te), "ordered": (idx[V.visit <= 80], idx[V.visit > 80])}
on_cf = V.site_id.isin(cf_sites).values
rows = []
# evaluate NST bags, raw IP bags, and agile-Cloudflare IP bags on both splits
for split, (a, b) in SPLITS.items():
    for rep, col in [("NST signatures", "nst_bag"), ("IP addresses", "ip_bag"), ("IP addresses, agile", "ip_agile")]:
        Xa, Xb = models.bag_matrices(V, a, b, [col])
        classes, (p,) = models.random_forest_proba(Xa, y[a], [Xb])
        ok = classes[p.argmax(1)] == y[b]
        rows.append(dict(split=split, representation=rep, dims=Xa.shape[1], accuracy=ok.mean(),
                         accuracy_cloudflare_sites=ok[on_cf[b]].mean(), accuracy_other_sites=ok[~on_cf[b]].mean()))
        R(f"[{split:7s}] {rep:20s} dims={Xa.shape[1]:6,d} accuracy={100 * ok.mean():.1f}% | sites on Cloudflare "
          f"{100 * ok[on_cf[b]].mean():.1f}% | other sites {100 * ok[~on_cf[b]].mean():.1f}%")
pd.DataFrame(rows).to_csv(config.results_path("sec08_address_agility.csv"), index=False)
R.save()
