#!/bin/bash
# Start all 40 direct-scenario configurations on 127.0.0.1 ports 86xx/87xx (background PIDs written to pids.txt).
#
# Session mode legend:
#   S  stateless tickets (encrypted ticket blob)
#   F  stateful tickets (server cache + session identifier)
#   N  no tickets / resumption disabled
#   Z  0-RTT enabled on top of the stack's default mode
#
# Optional env var:
#   LIBSRC  root folder holding compiled wolfSSL, s2n-tls, and Mbed TLS (default: lab/libsrc)
cd "$(dirname "$0")"
D=$PWD
S=$(cd ../servers && pwd)
LIB=${LIBSRC:-$(cd .. && pwd)/libsrc}
: > pids.txt

P13="NORMAL:-VERS-ALL:+VERS-TLS1.3"
bg() {
    "$@" >/dev/null 2>&1 &
    echo $! >> "$D/pids.txt"
}

# Materialize concrete paths inside the config templates before launching nginx/apache/haproxy/lighttpd.
for f in nginx.conf httpd.conf httpd_notk.conf haproxy.cfg haproxy_notk.cfg lighttpd.conf; do
    sed "s#__D__#$D#g; s#__S__#$S#g" "$f" > "run_$f"
done

nginx -c "$D/run_nginx.conf" -p "$D/"
apache2 -f "$D/run_httpd.conf" -k start
apache2 -f "$D/run_httpd_notk.conf" -k start
haproxy -D -f run_haproxy.cfg -p haproxy.pid
haproxy -D -f run_haproxy_notk.cfg -p haproxy_notk.pid
bg lighttpd -D -f run_lighttpd.conf

# start Node.js and Go TLS servers
(
    cd "$S"
    bg node nodesrv.js 8641 stateless
    bg node nodesrv.js 8642 stateful
)

for m in "8651 stateless" "8652 stateful" "8653 off"; do
    set -- $m
    bg "$S/gosrv/gosrv" -mode "$2" -addr "127.0.0.1:$1" -cert "$S/certs/site-c.crt" -key "$S/certs/site-c.key"
done

# s2n-tls, GnuTLS, wolfSSL, and Mbed TLS CLI test servers
bg "$LIB/s2n-tls/build/bin/s2nd" --ciphers default_tls13 --cert "$S/certs/site-a.crt" --key "$S/certs/site-a.key" --parallelize -w 127.0.0.1 8661
bg "$LIB/s2n-tls/build/bin/s2nd" --ciphers default_tls13 --cert "$S/certs/site-a.crt" --key "$S/certs/site-a.key" --parallelize -w -T 127.0.0.1 8663
bg "$LIB/s2n-tls/build/bin/s2nd" --ciphers default_tls13 --cert "$S/certs/site-a.crt" --key "$S/certs/site-a.key" --parallelize -w -E 16384 127.0.0.1 8664

G="gnutls-serv -q --http --disable-client-cert --priority $P13 --x509certfile $S/certs/site-a.crt --x509keyfile $S/certs/site-a.key"
bg $G -p 8671
bg $G -p 8673 --noticket
bg $G -p 8674 --earlydata

W="-v 4 -c $S/certs/site-a.crt -k $S/certs/site-a.key -d -i -g"
(
    cd "$LIB/wolfssl"
    bg ./build/examples/server/server $W -p 8681
    bg ./build/examples/server/server $W -p 8683 -T a
    bg ./build_ed/examples/server/server $W -p 8684 -0
)

M="server_addr=127.0.0.1 crt_file=$S/certs/site-a.crt key_file=$S/certs/site-a.key force_version=tls13 auth_mode=none"
bg "$LIB/mbedtls/build/programs/ssl/ssl_server2" $M server_port=8691 tickets=1
bg "$LIB/mbedtls/build/programs/ssl/ssl_server2" $M server_port=8693 tickets=0
bg "$LIB/mbedtls/build_ed/programs/ssl/ssl_server2" $M server_port=8694 tickets=1 early_data=1 max_early_data_size=16384

(
    cd "$S"
    bg java -cp javasrv NstServer 8701 javasrv/site-a.p12
    bg java -Djdk.tls.server.enableSessionTicketExtension=false -cp javasrv NstServer 8702 javasrv/site-a.p12
    bg java -Djdk.tls.server.enableSessionTicketExtension=false -Djdk.tls.server.newSessionTicketCount=0 -cp javasrv NstServer 8703 javasrv/site-a.p12
)

(
    cd "$S/rustlssrv"
    for m in "8711 stateful" "8712 stateless" "8713 off" "8714 stateful early"; do
        set -- $m
        bg ./target/release/rustlssrv "127.0.0.1:$1" "$2" ${3:-}
    done
)

(
    cd "$S/boringsrv"
    bg ./target/release/boringsrv 127.0.0.1:8721 stateless
    bg ./target/release/boringsrv 127.0.0.1:8723 noticket
    bg ./target/release/boringsrv 127.0.0.1:8724 stateless early
)

sleep 3
echo "direct scenario started"
