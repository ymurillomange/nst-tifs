#!/usr/bin/env python3
"""Concentration, LUT growth, sharing, and record-index distribution of NST signatures in Deep (Fig. 4, Section VI-A).

Reads Deep connections and writes results/sec06_concentration.{txt,json} and results/figures/fig_concentration.pdf.
"""
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import data, plotting
from nstlib.plotting import plt
from nstlib.report import Report

R = Report("sec06_concentration")
# load Deep connections and restrict to ticket-bearing rows
df = data.load_deep(["site_id", "server_name", "signature", "record_indices", "record_lengths", "nst_lengths", "entity"])
t = df[df.signature != "NO_NST"]

# compute signature rank distribution and sharing statistics
vc = t.signature.value_counts()
# Signatures alternate idx_len_idx_len..., so odd-indexed tokens hold the record lengths.
lengths = t.signature.str.split("_").apply(lambda p: p[1::2]).explode()
vl = lengths.value_counts()
# Find smallest k whose top-k signatures cover 90% of ticket-bearing connections
cum = vc.cumsum() / vc.sum()
k90 = int((cum < 0.9).sum() + 1)
names_per_sig = t.groupby("signature").server_name.nunique().reindex(vc.index)
sigs_per_name = t.groupby("server_name").signature.nunique()
R(f"signatures={len(vc)} | record lengths={len(vl)} | top signatures for 90% of the connections with tickets={k90}")
R(f"server names per signature: median={names_per_sig.median():g} max={names_per_sig.max()} ({names_per_sig.idxmax()}) | "
  f"signatures of a single server name={100 * (names_per_sig == 1).mean():.1f}% | "
  f"server names with a single signature={100 * (sigs_per_name == 1).mean():.1f}%")
# inspect the two main record-index bands (4: coalesced stacks; 7-8: one-message-per-record stacks)
first = t.record_indices.str.split("_").str[0].astype(int)
for name, cond in [("index 4", first == 4), ("indices 7-8", first.isin([7, 8]))]:
    e = t[cond].entity.value_counts(normalize=True).head(5)
    R(f"band {name}: {100 * cond.mean():.1f}% of the connections with tickets | entities: "
      + " | ".join(f"{k} {100 * v:.1f}%" for k, v in e.items()))
# classify ticket packing into single ticket, coalesced into one record, or split across records
n_tickets = t.nst_lengths.str.count("_") + 1
n_records = t.record_indices.str.count("_") + 1
packing = np.where(n_tickets == 1, "single ticket",
                   np.where(n_records == 1, "two or more tickets in one record", "tickets in separate records"))
R("packing: " + ", ".join(f"{k}={100 * v:.1f}%" for k, v in pd.Series(packing).value_counts(normalize=True).items()))

# simulate LUT saturation by accumulating distinct signatures across 10 random site orderings
per_site = t.groupby("site_id").signature.apply(set)
len_per_site = pd.Series({k: {x for s in v for x in s.split("_")[1::2]} for k, v in per_site.items()})
rng = np.random.RandomState(0)
gs, gl = [], []
for _ in range(10):
    a, b, s1, s2 = [], [], set(), set()
    for k in rng.permutation(per_site.index):
        s1 |= per_site[k]
        s2 |= len_per_site[k]
        a.append(len(s1))
        b.append(len(s2))
    gs.append(a)
    gl.append(b)
gs, gl = np.array(gs), np.array(gl)
R(f"LUT growth (mean of 10 orders): {gs.mean(0)[99]:.0f} signatures after 100 sites, {gs.mean(0)[999]:.0f} after 1,000, "
  f"{gs.mean(0)[-1]:.0f} after {gs.shape[1]:,}")
R.value("signatures", len(vc))
R.value("record_lengths", len(vl))
R.value("top90", k90)

# plot Figure 4 (4-panel concentration and record layout summary)
plt.rcParams.update({"font.size": 7, "axes.labelsize": 7, "axes.titlesize": 7, "xtick.labelsize": 6,
                     "ytick.labelsize": 6, "legend.fontsize": 6, "axes.grid": False})
fig, ((a1, a2), (a3, a0)) = plt.subplots(2, 2, figsize=(plotting.COLUMN_WIDTH, 2.6))
# panel (d): heatmap of record index distribution per 20-byte length bin
rec = pd.DataFrame({"pos": t.record_indices.str.split("_"), "size": t.record_lengths.str.split("_")}).explode(["pos", "size"]).astype(int)
rec = rec[(rec.pos <= 10) & (rec["size"] <= 1100)]
bins = np.arange(0, 1101, 20)
H = np.zeros((10, len(bins) - 1))
for p in range(1, 11):
    H[p - 1], _ = np.histogram(rec.loc[rec.pos == p, "size"], bins=bins)
tot = H.sum(0)
# Normalize column-wise so each 20-byte length bin adds up to 100% across record indices 1..10.
# That way we can compare where tickets sit in the handshake at a glance regardless of bin popularity.
Pct = np.where(tot > 0, 100 * H / np.where(tot > 0, tot, 1), np.nan)
cmap = plt.get_cmap("Greys").copy()
cmap.set_bad("white")
im = a0.imshow(np.ma.masked_invalid(Pct), aspect="auto", origin="lower", cmap=cmap, vmin=0, vmax=100,
               interpolation="nearest", extent=[bins[0], bins[-1], 0.5, 10.5])
a0.set_xlabel("Record length (bytes)")
a0.set_ylabel("Record index")
a0.set_yticks([1, 4, 7, 10])
cb = fig.colorbar(im, cax=a0.inset_axes([1.04, 0, 0.06, 1]))
cb.set_label(r"Records (\%)", fontsize=6)
cb.ax.tick_params(labelsize=6)
a0.set_title("(d) Index per length", fontsize=7)
# panel (a): rank-frequency bars and cumulative curves for signatures vs lengths
r = np.arange(1, len(vc) + 1)
a1.bar(r, vc.values / 1e5, width=1.0, color="0.78", lw=0)
a1.set_xlim(0, len(vc) + 1)
a1.set_xlabel("Rank")
a1.set_ylabel(r"Connections ($\times 10^5$)")
a1b = a1.twinx()
a1b.grid(False)
a1b.plot(r, 100 * vc.cumsum().values / vc.sum(), color="black", lw=1.1)
a1b.plot(np.arange(1, len(vl) + 1), 100 * vl.cumsum().values / vl.sum(), color="black", ls="--", lw=1.0)
a1b.axhline(90, color="0.5", lw=0.6, ls=":")
a1b.annotate(f"top {k90}: 90\\%", (k90, 90), xytext=(k90 + 30, 70), fontsize=6, arrowprops=dict(arrowstyle="-", lw=0.5))
a1b.set_ylim(0, 102)
a1b.set_ylabel(r"Cumulative (\%)", fontsize=7)
a1b.tick_params(labelsize=6)
a1.set_title("(a) Concentration of signatures", fontsize=7)
# panel (b): min/mean/max LUT growth bands as sites are crawled
x = np.arange(1, gs.shape[1] + 1)
for c, ls in [(gs, "-"), (gl, "--")]:
    a2.fill_between(x, c.min(0), c.max(0), color="0.85", lw=0)
    a2.plot(x, c.mean(0), color="black", ls=ls, lw=1.1)
a2.text(x[-1], gs.mean(0)[-1] + 2, "signatures", fontsize=6, ha="right", va="bottom")
a2.text(x[-1], gl.mean(0)[-1] + 8, "record lengths", fontsize=6, ha="right", va="bottom")
a2.set_ylim(0, 210)
a2.set_xlabel("Number of sites")
a2.set_ylabel("Distinct values")
a2.set_title("(b) Growth of the LUT", fontsize=7)
# panel (c): sorted server-name multiplicity per signature on log scale
med, mx, fmx = int(np.median(names_per_sig.values)), int(names_per_sig.max()), names_per_sig.idxmax()
a3.plot(np.arange(1, len(names_per_sig) + 1), np.sort(names_per_sig.values)[::-1], color="black", lw=1.1)
a3.set_yscale("log")
a3.set_xlabel("Signature rank")
a3.set_ylabel("Server names")
a3.axhline(med, color="0.5", lw=0.6, ls=":")
a3.annotate(f"median: {med}", (len(names_per_sig) * 0.5, med), xytext=(len(names_per_sig) * 0.45, med * 2.2), fontsize=6)
a3.annotate(f"max: {mx:,} ({fmx.replace('_', chr(92) + '_')})", (1, mx), xytext=(18, mx * 0.3), fontsize=6,
            arrowprops=dict(arrowstyle="-", lw=0.5))
a3.set_title("(c) Sharing of the signatures", fontsize=7)
for ax in (a0, a1, a2, a3, a1b):
    ax.set_box_aspect(0.78)
fig.tight_layout(pad=0.3, w_pad=1.2, h_pad=0.5)
plotting.save(fig, "fig_concentration.pdf")
R.save()
