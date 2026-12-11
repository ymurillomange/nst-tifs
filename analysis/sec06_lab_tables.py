#!/usr/bin/env python3
"""Build Tables III and IV from lab matrices and compute Deep signature coverage (Section VI-B).

Reads lab/results/reference/*_matrix.txt by default (or LAB_RESULTS if set) together with Deep connections,
and writes results/tables/tab_lab_direct.tex, results/tables/tab_lab_proxy.tex, and sec06_lab_tables.{txt,json}.
"""
import ast
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from nstlib import config, data
from nstlib.report import Report

R = Report("sec06_lab_tables")
LAB = os.environ.get("LAB_RESULTS", config.LAB_REFERENCE)

t = data.load_deep(["signature"])
t = t[t.signature != "NO_NST"]
counts = t.signature.value_counts()
SHARE = (100 * counts / len(t)).to_dict()


def pct(s):
    """Format a signature's share in Deep for LaTeX table cells.

    Args:
        s: Signature string.

    Returns:
        Formatted percentage string, '$<$0.1' if below 0.05%, or '--' if unseen in Deep.
    """
    if s not in SHARE:
        return "--"
    return "$<$0.1" if SHARE[s] < 0.05 else f"{SHARE[s]:.1f}"


def sig(s):
    """Wrap a signature token in the paper's LaTeX \\sig macro.

    Args:
        s: Signature string.

    Returns:
        LaTeX string '\\sig{s}'.
    """
    return f"\\sig{{{s}}}"


def read_matrix(path):
    """Parse (label_prefix, full_sigs, resumed_sigs) tuples from a lab matrix file.

    Args:
        path: Path to direct_matrix.txt or proxy_matrix.txt.

    Returns:
        List of (prefix_str, full_list, resumed_list) tuples.
    """
    rows = []
    for line in open(path):
        m = re.search(r"^(.*?)\s+full=(\[.*?\])\s+resumed=(\[.*?\])", line)
        if m:
            rows.append((m.group(1), ast.literal_eval(m.group(2)), ast.literal_eval(m.group(3))))
    return rows


# load reference (or user-provided) direct and proxy matrices
direct = read_matrix(os.path.join(LAB, "direct_matrix.txt"))
proxy = read_matrix(os.path.join(LAB, "proxy_matrix.txt"))

# compute coverage of Deep ticket-bearing connections by lab signatures
lab_sigs = {s for _, f, r in direct + proxy for s in f + r if s != "-"}
hit = [s for s in counts.index if s in lab_sigs]
first = t.signature.str.split("_").str[0].astype(int)
band = t[first.isin([7, 8])]
R(f"signatures measured in the lab: {len(lab_sigs)} | also observed in Deep: {len(hit)} of {len(counts)}, "
  f"{100 * counts[hit].sum() / counts.sum():.1f}% of the connections with tickets")
R(f"band at records 7-8: {100 * band.signature.isin(lab_sigs).mean():.1f}% of its connections carry a lab signature")
R(f"s2n-tls default signature 7_179: {SHARE.get('7_179', 0):.1f}% of the connections with tickets, "
  f"{t.signature.eq('7_179').sum():,} connections")
R.value("lab_signatures_in_deep", len(hit))
R.value("lab_share_pct", 100 * counts[hit].sum() / counts.sum())

# build Table III (direct scenario)
LIBRARIES = {"OpenSSL 3.0": "OpenSSL 3.0", "OpenSSL 3.5": "OpenSSL 3.5", "Go 1.24": "Go crypto/tls 1.24",
             "s2n-tls": "s2n-tls", "GnuTLS 3.8": "GnuTLS 3.8", "wolfSSL 5.9": "wolfSSL 5.9", "Mbed TLS 3.6": "Mbed TLS 3.6",
             "Java 21 JSSE": "Java 21 JSSE", "rustls 0.23": "rustls 0.23", "BoringSSL": "BoringSSL"}
SERVER = {"example server": "examples/server", "net/http": "net/http$^\\dagger$",
          "SSLServerSocket": "SSLServerSocket$^\\dagger$", "hyper": "Rust server$^\\dagger$",
          "Rust server": "Rust server$^\\dagger$", "boring 4": "Rust server$^\\dagger$", "ssl_server2": "ssl\\_server2"}
MODES = ["S", "F", "N", "Z"]  # stateless, stateful, no tickets, 0-RTT


def direct_cell(full, resumed, default):
    """Format one Table III cell as 'full_sig (share%) / resumed_sig'.

    Args:
        full: List of observed signatures on the initial full handshake.
        resumed: List of observed signatures on the resumed handshake (empty if Chrome did a full handshake).
        default: Whether this mode is the stack's default mode.

    Returns:
        Formatted LaTeX table cell string.
    """
    if not full:
        return "??"  # failed measurement
    if full == ["-"]:
        return "NO\\_NST"
    r = "full" if not resumed else ("NO\\_NST" if resumed == ["-"] else sig(resumed[0]))
    return f"{sig(full[0])}{'$^\\ast$' if default else ''} ({pct(full[0])}) / {r}"


stacks = {}
for prefix, full, resumed in direct:
    m = re.match(r"^(.*?)\s+([SFNZ])([* ])\s+\d+$", prefix)
    lib_sw, mode, default = m.group(1).strip(), m.group(2), m.group(3) == "*"
    lib = next(k for k in LIBRARIES if lib_sw.startswith(k))
    stacks.setdefault((lib, lib_sw[len(lib):].strip()), {})[mode] = direct_cell(full, resumed, default)

lines = []
openssl30 = [k for k in stacks if k[0] == "OpenSSL 3.0"]
for (lib, sw), cells in stacks.items():
    # Separate one-ticket-per-record stacks (top half) from coalescing stacks starting at rustls (bottom half)
    if lib == "rustls 0.23":
        lines.append("\\midrule")
    if lib == "OpenSSL 3.0":
        col = f"\\multirow{{{len(openssl30)}}}{{*}}{{OpenSSL 3.0}}" if (lib, sw) == openssl30[0] else ""
    else:
        col = LIBRARIES[lib]
    lines.append(f"{col} & {SERVER.get(sw, sw)} & " + " & ".join(cells.get(m, "n/s") for m in MODES) + " \\\\")

TABLE3 = r"""\begin{table*}[!t]
\caption{\nst Signatures in the Direct Lab Scenario\label{tab:lab-direct}}
\centering
\setlength{\tabcolsep}{3.5pt}
\scriptsize
\begin{tabular}{@{}llcccc@{}}
\toprule
Library & Server & Stateless tickets & Stateful tickets & No tickets & 0-RTT \\
\midrule
""" + "\n".join(lines) + r"""
\bottomrule
\end{tabular}
\vspace{2pt}
\scriptsize Each cell: signature of the full handshake (share in \% of the connections with tickets of \ddeep; --: not observed) / signature of the resumed session. $^\ast$: default mode of the stack. $^\dagger$: minimal server written for the lab on the library API; the others are distribution packages or test servers shipped with the library; BoringSSL is used through the boring 4.22 crate. No tickets: documented option to disable resumption; 0-RTT: enabled on top of the default mode. full: the server answers the resumption attempt with a full handshake; n/s: mode not supported. Upper block: one message per record policy; lower block: coalescing policy.
\end{table*}
"""

# build Table IV (reverse proxy and passthrough scenarios)
EDGES = {"nginx 1.24": "nginx 1.24", "HAProxy 2.8": "HAProxy 2.8", "Go reverse proxy": "Go crypto/tls 1.24",
         "rustls Acceptor": "rustls 0.23", "OpenSSL edge (C)": "OpenSSL 3.0", "HAProxy passthrough": "HAProxy (L4)"}
TENANTS = ["base", "long", "mode", "notk", "zrtt", "data", "dfrd"]
# Long-SNI tenants on nginx/passthrough sit on a 16-byte OpenSSL cipher block boundary (+/-16 B jitter).
BOUNDARY = {("nginx 1.24", "long"), ("HAProxy passthrough", "long")}

edges = {}
for prefix, full, _ in proxy:
    m = re.match(r"^(.*?)\s+(\w+)\s+\S+$", prefix)
    edges.setdefault(m.group(1).strip(), {})[m.group(2)] = full


def proxy_cell(edge, tenant, full):
    """Format one Table IV cell with optional block-boundary dagger and Deep share.

    Args:
        edge: Edge software label.
        tenant: Tenant factor name (for example 'base' or 'long').
        full: List of observed signatures on full handshake.

    Returns:
        Formatted LaTeX table cell string.
    """
    if not full:
        return "??"
    if full == ["-"]:
        return "NO\\_NST"
    return f"{sig(full[0])}{'$^\\ddagger$' if (edge, tenant) in BOUNDARY else ''} ({pct(full[0])})"


lines = []
for edge, tenants in edges.items():
    if edge == "HAProxy passthrough":
        lines.append("\\midrule")
    cells = [proxy_cell(edge, k, tenants[k]) if k in tenants else "n/s" for k in TENANTS]
    others = [tenants[k][0] for k in ("gosv", "bssl") if tenants.get(k) and tenants[k] != ["-"]]
    cells.append(f"\\cl{{{sig(others[0])}}}{{{sig(others[1])}}}" if len(others) == 2 else "n/a")
    lines.append(f"{EDGES.get(edge, edge)} & " + " & ".join(cells) + " \\\\")
    distinct = sum(1 for k, f in tenants.items() if k != "base" and f and f[0] != tenants["base"][0])
    R(f"{edge}: {distinct} of {len(tenants) - 1} tenants have a signature different from the base tenant")

pt = edges.get("HAProxy passthrough", {})
other_pct = " and ".join(pct(pt[k][0]) + ("\\%" if pct(pt[k][0]) != "--" else "")
                         for k in ("gosv", "bssl") if pt.get(k) and pt[k] != ["-"])
TABLE4 = r"""\begin{table*}[!t]
\caption{\nst Signatures in the Reverse Proxy and Passthrough Lab Scenarios\label{tab:lab-proxy}}
\centering
\setlength{\tabcolsep}{3pt}
\scriptsize
\newcommand{\cl}[2]{\begin{tabular}[c]{@{}c@{}}#1\\#2\end{tabular}}
\begin{tabular}{@{}lccccccccc@{}}
\toprule
Frontend & Base tenant & \cl{Long}{name} & \cl{Alternative}{mode} & \cl{No}{tickets} & 0-RTT & \cl{Ticket}{data} & Deferred & \cl{Other}{library} \\
\midrule
""" + "\n".join(lines) + r"""
\bottomrule
\end{tabular}
\vspace{2pt}
\scriptsize Each cell: signature of the full handshake (share in \% of the connections with tickets of \ddeep; --: not observed). Base tenant: default configuration and server name of 8 characters; long name: server name of 32 characters; alternative mode: stateful, or stateless for rustls; no tickets; 0-RTT; per-tenant data in the ticket; deferred: ticket issued after the response of the backend. Upper block: (b) reverse proxies, i.e., nginx, HAProxy and a C edge on OpenSSL 3.0, a Go reverse proxy and a rustls Acceptor; lower block: (c) HAProxy passthrough (L4) to nginx backends configured as each tenant and to Go and BoringSSL backends (other library, """ + other_pct + r"""). $^\ddagger$: the session state lies at a 16-byte block boundary, so each ticket randomly takes 287 or 303 bytes. n/s: not supported per tenant; n/a: not applicable.
\end{table*}
"""

os.makedirs(config.TABLES, exist_ok=True)
for name, tex in [("tab_lab_direct.tex", TABLE3), ("tab_lab_proxy.tex", TABLE4)]:
    with open(os.path.join(config.TABLES, name), "w") as f:
        f.write(tex)
    R(f"table: {os.path.join(config.TABLES, name)}")
if "??" in TABLE3 + TABLE4:
    R("WARNING: some lab cells have no measurement (??); check the lab run")
R.save()
