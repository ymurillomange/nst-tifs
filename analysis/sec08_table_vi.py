#!/usr/bin/env python3
"""Assemble Table VI (closed-world accuracy and runtime) from closed-world, classifier, and SOTA CSVs.

Reads sec08_closed_world.csv, sec08_classifiers.csv, sec08_page_signature.json, and (when available)
sota_closed_world.csv, writing results/tables/tab_wf.tex. Set WEIGHTING=tfidf (default) or counts for SVM/MLP.
"""
import json
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import config

WEIGHTING = {"tfidf": "TF-IDF", "counts": "counts"}[os.environ.get("WEIGHTING", "tfidf")]
cw = pd.read_csv(config.results_path("sec08_closed_world.csv"))
cl = pd.read_csv(config.results_path("sec08_classifiers.csv"))
ps = json.load(open(config.results_path("sec08_page_signature.json")))


def get(d, split, **k):
    """Select the single result row matching split and exact column filters.

    Args:
        d: Results DataFrame.
        split: Split name ('random' or 'ordered').
        **k: Additional column equality filters.

    Returns:
        First matching row as a pandas Series.
    """
    mask = d.split == split
    for c, v in k.items():
        mask = mask & (d[c] == v)
    return d[mask].iloc[0]


def pct(x):
    """Format a [0, 1] accuracy value as a one-decimal percentage string.

    Args:
        x: Accuracy fraction.

    Returns:
        Formatted percentage string.
    """
    return f"{100 * x:.1f}"


ROWS = []


def timing(r):
    """Extract training plus prediction time in seconds, or None if missing.

    Args:
        r: Row dict or pandas Series (or None).

    Returns:
        Runtime in seconds as float, or None.
    """
    return None if r is None or pd.isna(r.get("seconds")) else float(r["seconds"])


def row(label, random, ordered, seconds=None):
    """Register a table row and emit a placeholder resolved after all rows are known.

    Args:
        label: Classifier label for the first LaTeX column.
        random: Random-split accuracy in [0, 1].
        ordered: Ordered-split accuracy in [0, 1].
        seconds: Optional total runtime in seconds for the random split.

    Returns:
        Placeholder string '@ROWk@' to be replaced by format_rows().
    """
    ROWS.append((label, random, ordered, seconds))
    return f"@ROW{len(ROWS) - 1}@"


def format_rows(lines):
    """Replace @ROWk@ placeholders with formatted LaTeX cells, bolding the best value per column.

    Args:
        lines: List of LaTeX body lines containing @ROWk@ placeholders and section headers.

    Returns:
        List of formatted LaTeX lines.
    """
    def col(k):
        """Return all non-None values in column index k across registered ROWS.

        Args:
            k: Tuple element index inside ROWS (1=random, 2=ordered, 3=seconds).

        Returns:
            List of non-None numeric values.
        """
        return [r[k] for r in ROWS if r[k] is not None]

    best = [max(col(1)), max(col(2)), min(col(3))]

    def bold(text, is_best):
        """Wrap text in \\textbf{} when is_best is True.

        Args:
            text: Cell text.
            is_best: Whether this cell holds the column optimum.

        Returns:
            Original text or LaTeX bold-wrapped text.
        """
        return f"\\textbf{{{text}}}" if is_best else text

    out = []
    for line in lines:
        if line.startswith("@ROW"):
            label, random, ordered, seconds = ROWS[int(line[4:-1])]
            t = "--" if seconds is None else bold(f"{seconds:.1f}", seconds == best[2])
            line = f"{label} & {bold(pct(random), random == best[0])} & {bold(pct(ordered), ordered == best[1])} & {t} \\\\"
        out.append(line)
    return out


def nst(split):
    """Look up the closed-world NST-signatures RF row for a given split.

    Args:
        split: Split name ('random' or 'ordered').

    Returns:
        Matching pandas Series row.
    """
    return get(cw, split, representation="NST signatures")


def ip(split):
    """Look up the closed-world IP-addresses RF row for a given split.

    Args:
        split: Split name ('random' or 'ordered').

    Returns:
        Matching pandas Series row.
    """
    return get(cw, split, representation="IP addresses")


# Assemble NST, IP, NST+IP, and (if already run) SOTA rows into the final LaTeX tabular body.
lines = [f"\\multicolumn{{4}}{{@{{}}l}}{{\\textit{{Bag of NST signatures, $|\\Sigma| = {nst('ordered').dims}$ dimensions}}}} \\\\",
         row("RF (counts)", nst("random").accuracy, nst("ordered").accuracy, timing(nst("random"))),
         row("RF, TF-IDF", get(cl, "random", classifier="RF", weighting="TF-IDF").accuracy,
             get(cl, "ordered", classifier="RF", weighting="TF-IDF").accuracy,
             timing(get(cl, "random", classifier="RF", weighting="TF-IDF")))]
# append Linear SVM and MLP rows when present in sec08_classifiers.csv
for label, name, weighting in [("Linear SVM", "linear SVM", WEIGHTING), ("MLP", "MLP", WEIGHTING)]:
    if not (cl.classifier == name).any():
        continue
    lines.append(row(label, get(cl, "random", classifier=name, weighting=weighting).accuracy,
                     get(cl, "ordered", classifier=name, weighting=weighting).accuracy,
                     timing(get(cl, "random", classifier=name, weighting=weighting))))
lines.append(row("1-NN, Jaccard (random visit)", ps["nn_random"], ps["nn_first"]))
lines += ["\\midrule", f"\\multicolumn{{4}}{{@{{}}l}}{{\\textit{{Bag of IP addresses, $|\\Sigma| = {format(ip('random').dims, ',').replace(',', '{,}')}$ dimensions}}}} \\\\",
          row("RF (counts)", ip("random").accuracy, ip("ordered").accuracy, timing(ip("random")))]
# include combined NST+IP row if sec08_closed_world.py produced it
if (cw.representation == "NST + IP").any():
    def both(split):
        """Look up the closed-world NST+IP RF row for a given split.

        Args:
            split: Split name ('random' or 'ordered').

        Returns:
            Matching pandas Series row.
        """
        return get(cw, split, representation="NST + IP")

    lines += ["\\midrule", "\\multicolumn{4}{@{}l}{\\textit{Bags of NST signatures and IP addresses}} \\\\",
              row("RF (counts)", both("random").accuracy, both("ordered").accuracy, timing(both("random")))]
lines += ["\\midrule", "\\multicolumn{4}{@{}l}{\\textit{State of the art WF attacks}} \\\\"]
sota_csv = config.results_path("sota_closed_world.csv")
sota = pd.read_csv(sota_csv).set_index("attack") if os.path.exists(sota_csv) else None
for label, key in [("CUMUL~\\cite{panchenko2016cumul}", "CUMUL"), ("FineWP~\\cite{shen2021finewp}", "FineWP"),
                   ("Holmes \\& Watson~\\cite{holmesandwatson}", "HolmesWatson")]:
    if sota is not None and key in sota.index:
        lines.append(row(label, sota.loc[key, "random"], sota.loc[key, "ordered"], timing(sota.loc[key])))
    else:
        lines.append(f"{label} & \\tbd{{X}} & \\tbd{{X}} & \\tbd{{X}} \\\\")
TABLE = r"""\begin{table}[!t]
\caption{Closed-World Website Fingerprinting Accuracy (\%)\label{tab:baselines}}
\centering
\scriptsize
\setlength{\tabcolsep}{4pt}
\begin{tabular}{@{}lccc@{}}
\toprule
Classifier & Random & Ordered & Time (s) \\
\midrule
""" + "\n".join(format_rows(lines)) + r"""
\bottomrule
\end{tabular}
\end{table}
"""
os.makedirs(config.TABLES, exist_ok=True)
with open(os.path.join(config.TABLES, "tab_wf.tex"), "w") as f:
    f.write(TABLE)
print(TABLE)
