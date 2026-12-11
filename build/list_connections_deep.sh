#!/bin/bash
# List the h2 + TLS 1.3 connections of every visit of Deep (input of build_deep.py and build_ja4s_nst.py).
#
#   SITES        list of URLs, line N = site N (Tranco order)
#   VALID_SITES  site ids that completed the campaign (one per line, first field)
#   VISITS       one line per visit: <cnx file name> <site id> <visit number>
#   CNX_DIR      folder with the cnx files of the dissector
#   OUT          output file (default: connections_list.txt)
#
# Output columns: site_id visit url cnx_file conn_id src_port dst_ip server_name
set -euo pipefail
: "${SITES:?}" "${VALID_SITES:?}" "${VISITS:?}" "${CNX_DIR:?}"
OUT=${OUT:-connections_list.txt}
echo "#1site_id 2visit 3url 4cnx_file 5conn_id 6src_port 7dst_ip 8server_name" > "$OUT"
# filter each visit cnx file down to HTTP/2 + TLS 1.3 (0x304) connections for valid sites only
gawk -v CNX_DIR="$CNX_DIR" '
ARGIND == 1 { valid[$1] = 1; next }
ARGIND == 2 { url[FNR] = $0; next }
ARGIND == 3 {
    file = $1; site = $2 + 0; visit = $3
    if (!(site in valid)) next
    path = CNX_DIR "/" file; found = 0
    while ((getline line < path) > 0) {
        split(line, c)
        if (c[324] == "h2" && c[354] == "http2_aux" && c[320] == "0x304") {
            print site, visit, url[site], file, c[222], c[4], c[6], c[316]; found = 1
        }
    }
    close(path)
    if (!found) print "  no h2 + TLS 1.3 connection in " path > "/dev/stderr"
}' "$VALID_SITES" "$SITES" "$VISITS" | sort -k1,1n -k2,2n -k5,5n >> "$OUT"
echo "done: $OUT"
