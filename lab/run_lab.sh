#!/bin/bash
# Run the full controlled lab suite (Tables III and IV): start direct + proxy scenarios, capture Chrome
# handshakes on lo, save matrices to results/run_<date>/, and compare against results/reference/.
# Needs root privileges so tcpdump can capture on the loopback interface.
#
#   Usage: sudo ./run_lab.sh
#
# Environment variables:
#   LIBSRC  directory with compiled wolfSSL, s2n-tls, and Mbed TLS checkouts
#   CHROME  path to an alternate Chrome binary (overrides system Chrome detection)
#   OUT       output folder (default: lab/results/run_<YYYYMMDD_HHMM>)
#   PCAP_DIR  where each capture is kept as pcapng with its TLS secrets embedded (default: $OUT/pcaps;
#             set it empty to keep nothing)
set -uo pipefail
LAB=$(cd "$(dirname "$0")" && pwd)
cd "$LAB"
OUT=${OUT:-$LAB/results/run_$(date +%Y%m%d_%H%M)}
mkdir -p "$OUT"
export PCAP_DIR=${PCAP_DIR-$OUT/pcaps}

stop() {
    proxy/stop.sh >/dev/null 2>&1
    direct/stop.sh >/dev/null 2>&1
}
trap stop EXIT
stop

if ! direct/start.sh || ! proxy/start.sh; then
    echo "could not start the scenarios"
    exit 1
fi
sleep 3

# Check every configured port is listening on the socket table (wolfSSL example server exits on bare TCP probes without a TLS ClientHello)
python3 - <<'PY' || exit 1
import subprocess
import sys

sys.path.insert(0, "direct")
sys.path.insert(0, "client")
import measure as md

ports = sorted({p for *_, d in md.STACKS for p in d.values()} | {8801, 8802, 8803, 8804, 8805, 8810, 9001})
listening = {
    int(l.split()[3].rsplit(":", 1)[1])
    for l in subprocess.run(["ss", "-ltnH"], capture_output=True, text=True).stdout.splitlines()
}
down = [p for p in ports if p not in listening]
print(f"ports listening: {len(ports) - len(down)}/{len(ports)}" + (f"  NOT STARTED: {down}" if down else ""))
sys.exit(1 if down else 0)
PY

echo "[1/2] direct scenario (40 configurations)"
python3 direct/measure.py | tee "$OUT/direct_matrix.txt"
echo "[2/2] reverse proxy and passthrough scenarios"
python3 proxy/measure.py | tee "$OUT/proxy_matrix.txt"

{
    echo "# versions"
    nginx -v 2>&1
    apache2 -v | head -1
    haproxy -v | head -1
    lighttpd -v
    node -v
    go version
    gnutls-serv --version | head -1
    java -version 2>&1 | head -1
    openssl version
    CHROME_BIN=$(python3 -c 'import sys; sys.path.insert(0, "client"); import chrome; print(chrome.default_chrome())')
    [ -n "$CHROME_BIN" ] && "$CHROME_BIN" --version
    for d in wolfssl mbedtls s2n-tls; do
        echo "$d $(git -C "${LIBSRC:-$LAB/libsrc}/$d" rev-parse --short HEAD 2>/dev/null)"
    done
} > "$OUT/versions.txt" 2>&1

# Compare against reference matrices, distinguishing 16-byte OpenSSL AES block-boundary shifts from real diffs.
python3 - "$OUT" <<'PY'
import re
import sys


def rows(p):
    return [re.search(r"full=(\[.*?\])\s+resumed=(\[.*?\])", l).groups() for l in open(p) if "full=" in l]


def lengths(s):
    return sorted(int(x) for f in eval(s) for x in f.split("_")[1::2] if f != "-") if s != "[]" else []


for m in ["direct_matrix", "proxy_matrix"]:
    a = rows(f"results/reference/{m}.txt")
    b = rows(f"{sys.argv[1]}/{m}.txt")
    names = [l.split("full=")[0].strip() for l in open(f"{sys.argv[1]}/{m}.txt") if "full=" in l]
    same = 0
    boundary = 0
    diff = []
    for n, x, y in zip(names, a, b):
        if x == y:
            same += 1
            continue
        lx = lengths(x[0]) + lengths(x[1])
        ly = lengths(y[0]) + lengths(y[1])
        if len(lx) == len(ly) and lx and all(abs(u - v) in (0, 16) for u, v in zip(lx, ly)):
            boundary += 1
        else:
            diff.append(f"    {n}: reference {x[0]} {x[1]} | now {y[0]} {y[1]}")
    print(f"{m}: {same} identical, {boundary} at the OpenSSL block boundary (+-16 B), {len(diff)} different, of {len(a)}")
    if diff:
        print("\n".join(diff))
PY
if [ -n "$PCAP_DIR" ] && [ -d "$PCAP_DIR" ]; then
    # signatures read back from the saved captures, and checksums to ship them as a dataset
    python3 parse_pcaps.py "$PCAP_DIR" > "$OUT/pcap_signatures.txt"
    (cd "$PCAP_DIR" && find . -name '*.pcapng' | sort | xargs sha256sum > SHA256SUMS)
    echo "captures: $(tail -1 "$OUT/pcap_signatures.txt") in $PCAP_DIR"
fi
echo "results in $OUT"
