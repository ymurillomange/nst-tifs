#!/bin/bash
# List the h2 + TLS 1.3 connections of Wide (input of build_wide.py), using the same column layout as list_connections_deep.sh.
# In Wide the dissector processed all captures together into one global cnx file and one logtls file, so each
# connection is matched back to its capture by timestamp window (fields 10 and 12 inside TSTAMPS).
#
#   SITES      list of URLs, line N = site N
#   PCAP_LIST  lines "<capture id>.pcap -> .../capture_<n>_<site id>.pcap"
#   TSTAMPS    lines "<path>/cnx_<capture id>.txt <start> <end>"
#   CNX_ALL    combined cnx file of all captures
#   OUT        output file (default: connections_list_wide.txt)
set -euo pipefail
: "${SITES:?}" "${PCAP_LIST:?}" "${TSTAMPS:?}" "${CNX_ALL:?}"
OUT=${OUT:-connections_list_wide.txt}
TS=$(mktemp); trap 'rm -f "$TS"' EXIT
# Sort capture time windows by start timestamp so gawk can binary-search each connection below.
grep -v '^#' "$TSTAMPS" | sort -k2,2g > "$TS"  # windows sorted by start time
echo "#1site_id 2visit 3url 4cnx_file 5conn_id 6src_port 7dst_ip 8server_name" > "$OUT"
gawk -v TS="$TS" -v FU="$SITES" -v LP="$PCAP_LIST" '
function window(x,   lo, hi, mid, ans) {  # binary search for last capture window starting at or before x
    lo = 1; hi = n; ans = 0
    while (lo <= hi) { mid = int((lo + hi) / 2); if (s[mid] <= x) { ans = mid; lo = mid + 1 } else hi = mid - 1 }
    return ans
}
BEGIN {
    m = 0; while ((getline line < FU) > 0) url[++m] = line
    while ((getline line < LP) > 0) {
        nf = split(line, f)
        if (nf >= 3 && f[nf-1] == "->") {
            split(f[nf-2], a, "."); np = split(f[nf], b, "_"); split(b[np], c, "."); site_of[a[1] + 0] = c[1] + 0
        }
    }
    while ((getline line < TS) > 0) {
        split(line, a); n++; np = split(a[1], p, "_"); split(p[np], q, "."); cap[n] = q[1] + 0; s[n] = a[2] + 0; e[n] = a[3] + 0
    }
}
$1 ~ /^#/ { next }
{
    id = $222
    if (id !~ /^[0-9]+$/ || (id in seen)) next
    seen[id] = 1; total++
    if (!($324 == "h2" && $354 == "http2_aux" && $320 == "0x304")) next
    h2++
    k = window($10 + 0)
    if (!(k && $12 + 0 <= e[k])) { no_window++; next }
    if (!(cap[k] in site_of)) { no_site++; next }
    site = site_of[cap[k]]
    printf "%d 1 %s cnx_%09d.txt_tcp_ %s %s %s %s\n", site, url[site], cap[k], id, $4, $6, $316; ok++
}
END { printf "  connections: %d | h2 + TLS 1.3: %d | assigned: %d | outside any window: %d | capture without site: %d\n",
             total, h2, ok, no_window, no_site > "/dev/stderr" }
' "$CNX_ALL" | sort -k1,1n -k5,5n >> "$OUT"
echo "done: $OUT"
