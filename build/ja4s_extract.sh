#!/bin/bash
# Compute JA4S fingerprints of every capture in Deep using the FoxIO ja4 tool (https://github.com/FoxIO-LLC/ja4, python/ja4.py).
#
# Environment variables:
#   PCAP_DIR  captures directory (<file_id>.pcap)
#   KEY_DIR   TLS key logs directory (<file_id>.txt)
#   JA4       path to FoxIO python/ja4.py
#   OUT_DIR   output folder for per-capture JSON (<file_id>.json)
#   THREADS   parallel xargs workers (default: 8)
set -euo pipefail
: "${PCAP_DIR:?}" "${KEY_DIR:?}" "${JA4:?}" "${OUT_DIR:?}"
mkdir -p "$OUT_DIR"
export KEY_DIR JA4 OUT_DIR
one() {
    b=$(basename "$1" .pcap)
    # Only run ja4.py when the matching SSLKEYLOGFILE exists, otherwise decryption/correlation fails
    if [ -f "$KEY_DIR/$b.txt" ]; then
        python3 "$JA4" "$1" -key "$KEY_DIR/$b.txt" -J --ja4s --output "$OUT_DIR/$b.json" 2>/dev/null
    else
        echo "  no key log for $b" >&2
    fi
}
export -f one
# fan out across all pcaps in parallel via xargs
find -L "$PCAP_DIR" -type f -name "*.pcap" -print0 | xargs -0 -n 1 -P "${THREADS:-8}" bash -c 'one "$@"' _
echo "done: $OUT_DIR"
