#!/bin/bash
# Start reverse proxy (ECH shared, ports 8801-8805) and L4 passthrough (ECH split, port 8810) scenarios.
# Note: passthrough forwards traffic to direct-scenario servers, so direct/start.sh should already be running.
cd "$(dirname "$0")"
P=$PWD
B=$(cd ../backends && pwd)
: > pids.txt

bg() {
    "$@" >/dev/null 2>&1 &
    echo $! >> "$P/pids.txt"
}

# start plain HTTP/1.1 backends (9001: 1 kB go-api; 9003: 100 kB py-blog for deferred tickets)
[ -f certs/base.crt ] || ./gen_certs.sh
(cd "$B/api" && go build -o api . && bg ./api)
(cd "$B" && bg python3 blog.py)

# Fill concrete paths in nginx and HAProxy configs before starting the edges.
sed "s#__P__#$P#g" nginx.conf > run_nginx.conf
sed "s#__P__#$P#g" crtlist.txt > crtlist.run.txt
sed "s#__P__#$P#g" haproxy.cfg > run_haproxy.cfg

nginx -c "$P/run_nginx.conf" -p "$P/"
haproxy -D -f run_haproxy.cfg -p haproxy.pid
(cd goedge && go build -o goedge . && bg ./goedge)
(cd rustlsedge && cargo build --release -q -j2 && bg ./target/release/rustlsedge)
(cd cedge && gcc -O2 cedge.c -o cedge -lssl -lcrypto && bg ./cedge)
sleep 2
echo "proxy scenario started"
