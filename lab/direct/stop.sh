#!/bin/bash
# Stop all direct-scenario TLS servers (nginx, apache2, haproxy, and foreground workers) and clear lab ports.
# Takes no arguments; safe to invoke even if nothing is currently running.
cd "$(dirname "$0")"
D=$PWD
# stop daemonized nginx, apache, and haproxy instances first
nginx -c "$D/run_nginx.conf" -p "$D/" -s stop 2>/dev/null
apache2 -f "$D/run_httpd.conf" -k stop 2>/dev/null
apache2 -f "$D/run_httpd_notk.conf" -k stop 2>/dev/null
for p in haproxy.pid haproxy_notk.pid; do
    [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null
done
# Kill the remaining servers recorded in pids.txt and double-check sockets via free_ports.sh.
[ -f pids.txt ] && kill $(cat pids.txt) 2>/dev/null
: > pids.txt
../free_ports.sh
echo "direct scenario stopped"
