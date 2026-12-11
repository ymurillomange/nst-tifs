#!/bin/bash
# Run headless Chrome via Selenium (go_to_url.py) against a target URL and save SSLKEYLOGFILE,
# HAR traces, and optional packet captures or screenshots.
#
#   ./capture_visit.sh [options] <URL>
#
# Options:
#   -o, --out-dir DIR       output directory for keys/har/pcap (default: ./captures)
#   -n, --name PREFIX       filename prefix (default: <host>_<YYYYMMDD_HHMMSS>)
#       --http MODE         HTTP version to force: h1, h2, or h3 (default: h2)
#       --tls VER           pin TLS min/max version: 1.2 or 1.3 (default: 1.3)
#       --visits N          number of sequential visits inside Chrome (default: 1)
#       --flush-sockets     flush Chrome socket pools via JS between visits for TLS resumption
#       --sni HOST          map HOST to 127.0.0.1 for local lab targets
#       --cert-dir DIR      compute SPKI pins from *.crt files in DIR for self-signed certs
#       --pcap              capture network traffic with tcpdump (requires root / CAP_NET_RAW)
#       --port PORT         restrict tcpdump filter to TCP/UDP port PORT
#       --no-har            disable HAR export (keeps keylog-only runs fast)
#       --download          include response bodies inside HAR entries
#       --screenshot        save a PNG screenshot before closing Chrome
#       --timeout SEC       page load timeout in seconds (default: 30)
#       --idle-threshold MS network idle cutoff in ms for HAR capture (default: 5000)
#   -h, --help              show this help message
#
# Optional env vars:
#   IFACE   tcpdump capture interface when --pcap is set (defaults to lo with --sni, else any)
#   CHROME  override path to Chrome binary
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
OUT_DIR=./captures
NAME=""
URL=""
HTTP=h2
TLS=1.3
VISITS=1
FLUSH=0
SNI=""
CERT_DIR=""
PCAP=0
PORT=""
NO_HAR=0
DOWNLOAD=0
SCREENSHOT=0
TIMEOUT=30
IDLE=5000

usage() {
    sed -n '2,27p' "$0" | sed 's/^# \?//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        -u|--url) URL=${2:?}; shift 2 ;;
        -o|--out-dir) OUT_DIR=${2:?}; shift 2 ;;
        -n|--name) NAME=${2:?}; shift 2 ;;
        --http) HTTP=${2:?}; shift 2 ;;
        --tls) TLS=${2:?}; shift 2 ;;
        --visits) VISITS=${2:?}; shift 2 ;;
        --flush-sockets) FLUSH=1; shift ;;
        --sni) SNI=${2:?}; shift 2 ;;
        --cert-dir) CERT_DIR=${2:?}; shift 2 ;;
        --pcap) PCAP=1; shift ;;
        --port) PORT=${2:?}; shift 2 ;;
        --no-har) NO_HAR=1; shift ;;
        --download) DOWNLOAD=1; shift ;;
        --screenshot) SCREENSHOT=1; shift ;;
        --timeout) TIMEOUT=${2:?}; shift 2 ;;
        --idle-threshold) IDLE=${2:?}; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        -*) echo "unknown option: $1" >&2; usage >&2; exit 1 ;;
        *) URL="$1"; shift ;;
    esac
done

if [ -z "$URL" ]; then
    echo "error: target URL is required" >&2
    usage >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
# Build a clean filesystem-safe prefix from the URL host when --name is omitted.
if [ -z "$NAME" ]; then
    host=$(python3 -c 'import sys, urllib.parse as u; p = u.urlparse(sys.argv[1]); print((p.hostname or "site").replace(":", "_"))' "$URL")
    NAME="${host}_$(date +%Y%m%d_%H%M%S)"
fi

KEYLOG="$OUT_DIR/$NAME.keys"
export SSLKEYLOGFILE="$KEYLOG"

TD_PID=""
stop_tcpdump() {
    if [ -n "$TD_PID" ]; then
        kill "$TD_PID" 2>/dev/null || true
        wait "$TD_PID" 2>/dev/null || true
        TD_PID=""
    fi
}
trap stop_tcpdump EXIT

# Start tcpdump before Chrome connects so the initial ClientHello is captured
if [ "$PCAP" -eq 1 ]; then
    iface=${IFACE:-}
    if [ -z "$iface" ]; then
        [ -n "$SNI" ] && iface=lo || iface=any
    fi
    filter=""
    [ -n "$PORT" ] && filter="port $PORT"
    tcpdump -i "$iface" -U -w "$OUT_DIR/$NAME.pcap" $filter >/dev/null 2>&1 &
    TD_PID=$!
    sleep 0.8
fi

CMD=(
    python3 "$HERE/go_to_url.py"
    --url "$URL"
    --http "$HTTP"
    --tls "$TLS"
    --sslkeyfile "$KEYLOG"
    --visits "$VISITS"
    --timeout "$TIMEOUT"
    --idle-threshold "$IDLE"
)

[ "$NO_HAR" -eq 0 ] && CMD+=(--har "$OUT_DIR/$NAME.har")
[ "$DOWNLOAD" -eq 1 ] && CMD+=(--download)
[ "$FLUSH" -eq 1 ] && CMD+=(--flush-sockets)
[ "$SCREENSHOT" -eq 1 ] && CMD+=(--screenshot "$OUT_DIR/$NAME.png")
[ -n "$SNI" ] && CMD+=(--sni "$SNI")

# Compute SHA-256 SPKI pins from all *.crt files if a certificate directory was provided
if [ -n "$CERT_DIR" ]; then
    spki=$(python3 "$HERE/chrome.py" --spki-dir "$CERT_DIR" 2>/dev/null || true)
    [ -n "$spki" ] && CMD+=(--spki-list "$spki")
fi

"${CMD[@]}"

if [ "$PCAP" -eq 1 ]; then
    # Give tcpdump a moment to flush trailing packets before stopping it.
    sleep 0.5
    stop_tcpdump
fi
