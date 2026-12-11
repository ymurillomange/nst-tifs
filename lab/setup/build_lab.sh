#!/bin/bash
# Build all custom lab servers, HTTP backends, and proxy edges (run inside Docker after install_deps.sh and build_libraries.sh).
# Preserves existing certificates in servers/certs and proxy/certs because regenerating them can alter Java JSSE ticket sizes.
#
# Optional env vars:
#   J  parallel cargo build jobs (default: nproc)
set -euo pipefail
LAB=$(cd "$(dirname "$0")/.." && pwd)
J=${J:-$(nproc)}
S=$LAB/servers
P=$LAB/proxy
B=$LAB/backends

mkdir -p "$S/certs"
for s in site-a site-b site-c; do
    [ -f "$S/certs/$s.crt" ] || openssl req -x509 -nodes -days 3650 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -keyout "$S/certs/$s.key" -out "$S/certs/$s.crt" -subj "/CN=$s.local" 2>/dev/null
done
[ -f "$S/certs/site-b.pem" ] || cat "$S/certs/site-b.crt" "$S/certs/site-b.key" > "$S/certs/site-b.pem"
[ -f "$S/javasrv/site-a.p12" ] || openssl pkcs12 -export -in "$S/certs/site-a.crt" -inkey "$S/certs/site-a.key" \
    -name site-a -out "$S/javasrv/site-a.p12" -passout pass:lab
[ -f "$P/certs/base.crt" ] || "$P/gen_certs.sh"

(cd "$S/gosrv" && go build -o gosrv .)
(cd "$S/rustlssrv" && cargo build --release -q -j"$J")
(cd "$S/boringsrv" && cargo build --release -q -j"$J")
(cd "$S/javasrv" && javac NstServer.java)
(cd "$B/api" && go build -o api .)
(cd "$P/goedge" && go build -o goedge .)
(cd "$P/rustlsedge" && cargo build --release -q -j"$J")
(cd "$P/cedge" && gcc -O2 cedge.c -o cedge -lssl -lcrypto)
echo "lab built"
