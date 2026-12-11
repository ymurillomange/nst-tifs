#!/bin/bash
# Stop all reverse-proxy edges, HTTP backends, and L4 passthrough listeners.
# Safe to call repeatedly; leaves clean pids.txt and ensures lab ports are free.
cd "$(dirname "$0")"
P=$PWD
# stop nginx and haproxy via their pid files
nginx -c "$P/run_nginx.conf" -p "$P/" -s stop 2>/dev/null
[ -f haproxy.pid ] && kill "$(cat haproxy.pid)" 2>/dev/null
# terminate custom Go, Rust, C, and Python processes and clear proxy ports
[ -f pids.txt ] && kill $(cat pids.txt) 2>/dev/null
: > pids.txt
../free_ports.sh
echo "proxy scenario stopped"
