#!/usr/bin/env python3
"""Shared frontend proxy behavior in Deep (Table V, Section VI-D).

Classifies IPs into single-tenant vs. shared frontends, checks framing invariance behind shared Google IPs,
and writes Table V (results/tables/tab_shared.tex) and results/sec06_shared_frontends.{txt,json}.
"""
import os
import sys

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import config, data
from nstlib.frontends import is_cloudflare
from nstlib.report import Report

R = Report("sec06_shared_frontends")
GOOGLE_IP = "172.217.20.110"
MIN_CONN = 50

# classify each IP address by tenant count and signature diversity (excluding browser background SNIs)
df = data.load_deep(["dst_ip", "server_name", "signature", "record_lengths", "nst_lengths", "entity"])
own = df[~df.server_name.isin(data.BACKGROUND_SNIS)]
srv = own.groupby(["dst_ip", "server_name"]).agg(sig=("signature", data.mode), n=("signature", "size")).reset_index()
ip = srv.groupby("dst_ip").agg(names=("server_name", "nunique"), sigs=("sig", "nunique"), n=("n", "sum")).reset_index()
ip["cls"] = np.where(ip.names == 1, "single tenant", np.where(ip.sigs == 1, "shared, one signature", "shared, several signatures"))
shares = ip.groupby("cls").n.sum() / ip.n.sum() * 100
R(f"IP addresses (without background traffic): {len(ip):,} | connections: {ip.n.sum():,}")
for c in ["single tenant", "shared, one signature", "shared, several signatures"]:
    R(f"  {c:28s} {shares[c]:5.1f}% of the connections, {(ip.cls == c).sum():,} addresses")
    R.value(c, shares[c])

# check whether shared addresses with multiple signatures keep identical record framing on full handshakes
ja = data.load_deep_ja4s()
# In JA4S, chars [3:5] count ServerHello extensions; "03" marks resumed sessions, which skip certs and shift ticket indices.
resumed = ja.ja4s.str[3:5] == "03"
jf = ja[~ja.server_name.isin(data.BACKGROUND_SNIS) & ~resumed]
s2 = jf.groupby(["dst_ip", "server_name"]).agg(sig=("signature", data.mode), n=("conn_id", "size")).reset_index()
s2["framing"] = s2.sig.map(lambda s: "NO" if s == "NO_NST" else "_".join(s.split("_")[0::2]))
ip2 = s2.groupby("dst_ip").agg(names=("server_name", "nunique"), sigs=("sig", "nunique"),
                               framings=("framing", lambda s: s[s != "NO"].nunique()), n=("n", "sum"))
several = ip2[(ip2.names > 1) & (ip2.sigs > 1)]
R(f"shared addresses with several signatures whose record framing differs: {(several.framings > 1).sum()} of "
  f"{len(several):,} ({100 * several[several.framings > 1].n.sum() / ip2.n.sum():.2f}% of the connections)")

# compute share of Google shared IPs serving multiple signatures
entity = df.drop_duplicates("server_name").set_index("server_name").entity
s2["entity"] = s2.server_name.map(entity)
shared = s2.merge(ip2[ip2.names > 1][["sigs"]], left_on="dst_ip", right_index=True)
g = shared[shared.entity == "Google"].groupby("dst_ip").sigs.first()
R(f"Google: shared addresses with more than one signature: {100 * (g > 1).mean():.1f}%")
R.value("google_shared_ips_several_signatures_pct", 100 * (g > 1).mean())

# collect Table V rows for the example Google IP and Cloudflare signatures
rows = []
for name, x in ja[ja.dst_ip == GOOGLE_IP].groupby("server_name"):
    if len(x) >= MIN_CONN:
        rows.append((name, data.mode(x.signature), len(x), data.mode(x.ja4s)))
rows.sort(key=lambda r: (int(r[1].split("_")[1]) if r[1] != "NO_NST" else 0, r[0]))
R(f"Google {GOOGLE_IP}: {len(rows)} server names with >= {MIN_CONN} connections, JA4S {sorted({r[3] for r in rows})}")
for name, s, n, _ in rows:
    R(f"   {name:36s} {s:8s} {n}")

# Google NSTs grow one byte per character of the server name: NST length - |server name| is one of a few
# constants (Section VI-D). Band 4 only (single ticket record), background traffic excluded, per-name modal offset.
GOOGLE_OFFSETS = (419, 435, 448)
MIN_NAME_CONN = 20
gg = own[(own.entity == "Google") & own.signature.str.fullmatch(r"4_\d+")]
gg = gg.assign(off=gg.nst_lengths.str.split("_").str[0].astype(int) - gg.server_name.str.len())
fit = gg.off.isin(GOOGLE_OFFSETS)
R(f"Google band-4 connections (without background traffic): {len(gg):,} | NST length = |server name| + "
  f"{{{', '.join(map(str, GOOGLE_OFFSETS))}}} B in {100 * fit.mean():.2f}% of them")
for o in GOOGLE_OFFSETS:
    R(f"   offset {o} B: {100 * (gg.off == o).mean():5.2f}% of the connections")
R.value("google_sni_offset_fit_pct", 100 * fit.mean())
gm = gg.groupby("server_name").agg(off=("off", data.mode), n=("off", "size"), length=("server_name", lambda s: len(s.iloc[0])))
gm = gm[gm.n >= MIN_NAME_CONN]
R(f"   server names with >= {MIN_NAME_CONN} connections: {gm.off.isin(GOOGLE_OFFSETS).sum()} of {len(gm)} fit")
for o in GOOGLE_OFFSETS:
    x = gm[gm.off == o]
    R(f"   offset {o} B: {len(x)} server names, {x.length.nunique()} distinct name lengths ({x.length.min()}-{x.length.max()} chars)")
for name, r in gm[~gm.off.isin(GOOGLE_OFFSETS)].iterrows():
    R(f"   exception: {name} ({r.n} connections), NST length {r.off + r.length} B")

# Cloudflare splits customers mostly between 4_450 (no early_data) and 4_466 (0-RTT enabled)
total = int((df.signature != "NO_NST").sum())  # ticket-bearing connections in Deep (percentage denominator)
ips = df.dst_ip.drop_duplicates()
cf_ips = set(ips[ips.map(is_cloudflare)])
cf = df[df.dst_ip.isin(cf_ips)]
per_name = cf[cf.signature.isin(["4_450", "4_466"])].groupby("server_name").signature.agg(lambda s: "+".join(sorted(set(s))))
n_names = per_name.value_counts()
cfs = {s: dict(conn=int((cf.signature == s).sum()), names=int(n_names.get(s, 0)),
               tickets=data.mode(cf[cf.signature == s].nst_lengths)) for s in ["4_450", "4_466"]}
R(f"Cloudflare: {len(cf):,} connections, {len(cf_ips):,} addresses, {cf.server_name.nunique():,} server names | "
  f"server names with both signatures: {int(n_names.get('4_450+4_466', 0))}")
for s, d in cfs.items():
    R(f"   {s}: tickets {d['tickets']} B | {d['names']:,} server names with only this signature | {d['conn']:,} connections")


def pc(n):
    """Format a connection count's share of Deep ticket-bearing connections for LaTeX.

    Args:
        n: Connection count numerator.

    Returns:
        Formatted percentage string.
    """
    p = 100 * n / total
    return "$<$0.01" if p < 0.005 else (f"{p:.2f}" if p < 1 else f"{p:.1f}")


lines = [f"\\url{{{name}}} & \\sig{{{s}}} & {n:,} & {pc(n)} \\\\" for name, s, n, _ in rows]
t450, t466 = (int(cfs[s]["tickets"].split("_")[0]) for s in ["4_450", "4_466"])
TABLE = r"""\begin{table}[!t]
\caption{Examples of Shared Frontends in \ddeep \label{tab:shared}}
\centering
\scriptsize
\setlength{\tabcolsep}{6pt}
\begin{tabular}{@{}lcrr@{}}
\toprule
\multicolumn{4}{@{}l}{\textit{Google, """ + GOOGLE_IP + r"""}} \\
Server name & Signature & Connections & \% \\
\midrule
""" + "\n".join(lines) + r"""
\midrule
\multicolumn{4}{@{}l}{\textit{Cloudflare, """ + f"{len(cf_ips):,}" + r""" IP addresses}} \\
Tickets & Signature & Server names & \% \\
\midrule
""" + f"$2\\times{t450}$~B, no early\\_data & \\sig{{4_450}} & {cfs['4_450']['names']:,} & {pc(cfs['4_450']['conn'])} \\\\\n" \
    + f"$2\\times{t466}$~B, early\\_data (0-RTT) & \\sig{{4_466}} & {cfs['4_466']['names']:,} & {pc(cfs['4_466']['conn'])} \\\\" + r"""
\bottomrule
\end{tabular}
\vspace{2pt}
\scriptsize Google: Modal signatures for server names with $\ge$""" + str(MIN_CONN) + r""" connections. Cloudflare: Connections to published IPv4 ranges. \%: share of ticket-bearing connections in \ddeep.
\end{table}
"""
os.makedirs(config.TABLES, exist_ok=True)
with open(os.path.join(config.TABLES, "tab_shared.tex"), "w") as f:
    f.write(TABLE)
R(f"table: {os.path.join(config.TABLES, 'tab_shared.tex')}")
R.save()
