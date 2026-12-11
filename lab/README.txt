Controlled lab (Tables III and IV)
==================================

Local testbed for Section V-A. It measures how the TLS library, the session
mode and the proxy setup fix the NST signature. All servers listen on
127.0.0.1 and are visited with the same headless Chrome as the crawls. We
capture with tcpdump and decrypt with tshark using SSLKEYLOGFILE.

  direct/              13 TLS stacks in every session mode they support
                       (40 configurations, ports 86xx/87xx) and measure.py
  proxy/               5 TLS-terminating reverse proxies (8801-8805), one L4
                       passthrough (8810), the tenants in tenants.txt, and measure.py
  servers/             our own small servers (Go, rustls, BoringSSL, Java,
                       Node.js) and the certificates of the direct scenario
  backends/            plain HTTP/1.1 backends for the proxies (9001 returns
                       1 kB, 9003 returns 100 kB to get deferred tickets)
  client/              Selenium runner (go_to_url.py), capture wrapper
                       (capture_visit.sh) and signature parser (chrome.py)
  setup/               scripts run by docker build (dependencies, pinned
                       library builds, our servers)
  results/reference/   the measurements behind Tables III and IV


Running it
----------

The first build takes 20-30 minutes, each measurement pass about 15.

  docker build -t nstlab lab/
  mkdir -p out
  docker run --rm --shm-size=1g -v "$PWD/out:/out" -e OUT=/out nstlab

run_lab.sh starts every server, captures both scenarios, writes
direct_matrix.txt, proxy_matrix.txt and versions.txt to out/, and compares
them with results/reference/.

To check which stacks put the server name in their tickets (factor (4) in
Section VI-B), start the direct scenario and visit every stack in stateless
mode with a short and a long SNI:

  cd lab && direct/start.sh && python3 direct/measure_sni.py

In our run (data/lab/sni_matrix.txt) the ticket grows with the name for
nginx and HAProxy (OpenSSL, in 16-byte steps), JSSE and rustls (one byte per
character). It does not for Apache, lighttpd, Node.js, Go, s2n-tls, GnuTLS,
wolfSSL, Mbed TLS and BoringSSL.

To build Tables III and IV from your own run instead of the reference files:

  LAB_RESULTS=out python3 analysis/sec06_lab_tables.py

Captures
--------

run_lab.sh keeps every capture in out/pcaps (PCAP_DIR=out/pcaps; set
PCAP_DIR= to keep nothing). Each file is one configuration: two Chrome visits
to one server, the first with a full handshake and the second resumed. The
TLS secrets of Chrome's key log are written into the pcapng with
editcap --inject-secrets, so Wireshark and tshark decrypt it without the key
log. The folders are direct/ (Table III), proxy/ (Table IV) and sni/
(measure_sni.py), and the number after _p in the name is the server port.

At the end, run_lab.sh reads the signatures back from the files into
out/pcap_signatures.txt and writes out/pcaps/SHA256SUMS. The captures of our
run are in data/lab/pcaps (see data/README.txt). Anyone can then check the lab
cells with tshark only, without building the lab:

  python3 lab/parse_pcaps.py data/lab/pcaps

The capture helper can also be used alone to save the key log, a HAR file and
optionally a pcap of any URL:

  docker run --rm --shm-size=1g -v "$PWD/out:/out" nstlab \
    ./client/capture_visit.sh --http h2 --tls 1.3 -o /out https://example.com

OUT (output folder), CHROME (another browser binary) and LIBSRC (where the
libraries are compiled) can be changed with -e.


Output format
-------------

Each line of direct_matrix.txt has: library, server, mode (S stateless,
F stateful, N no tickets, Z 0-RTT, * marks the default), port, signature of
the full handshake, signature of the resumed one ("-" means no NST, "[]"
means Chrome fell back to a full handshake), cipher suite and key exchange
group.

proxy_matrix.txt has: edge, tenant, SNI, full and resumed signatures, and
how many tenants differ from the base one.


Things to know
--------------

- The image installs the current google-chrome-stable, but our runs used
  Google Chrome for Testing 146.0.7680.165 (data/lab/versions.txt), and
  another version of Chrome may change some cells. To use the same one,
  unzip it into out/ and pass it with CHROME:

    curl -fLO https://storage.googleapis.com/chrome-for-testing-public/146.0.7680.165/linux64/chrome-linux64.zip
    unzip -d out chrome-linux64.zip
    docker run --rm --shm-size=1g -v "$PWD/out:/out" -e OUT=/out \
      -e CHROME=/out/chrome-linux64/chrome nstlab

  Selenium Manager downloads the chromedriver that matches it.
- Keep the certificates that come with the repository (servers/certs/,
  proxy/certs/, servers/javasrv/site-a.p12). They are self-signed and their
  private keys were made only for this lab, so publishing them exposes
  nothing. build_lab.sh only creates new ones if they are missing, and the
  JSSE ticket changes by one byte (7_693 instead of 7_692) depending on the
  ECDSA signature encoding.
- On nginx and the HAProxy passthrough, the session of the "long" tenant
  sits right on an OpenSSL 16-byte block boundary, so its two tickets take
  287 or 303 bytes at random (7_303_8_287, 7_287_8_303, ...). The cases we saw
  are in results/reference/repeated_unstable_cells.txt, and run_lab.sh accepts
  +-16 byte differences there.
- s2nd --parallelize leaves children holding the port if it is killed hard;
  free_ports.sh cleans them up between runs.
- wolfSSL is built with -DWOLFSSL_CURVE25519=yes. Without X25519, Chrome sends
  a HelloRetryRequest and every ticket moves one record later (8_246 instead
  of 7_246). Its example server also exits when it gets a TCP connection
  without a ClientHello, so run_lab.sh checks the port with ss -ltnH.


Versions
--------

  nginx 1.24.0, Apache 2.4.58, HAProxy 2.8, lighttpd 1.4.74   Ubuntu packages, OpenSSL 3.0.13
  Node.js 22.22.0 (OpenSSL 3.5)                               tarball, servers/nodesrv.js
  Go 1.24.7                                                   tarball, servers/gosrv
  s2n-tls 998d4bb                                             source, s2nd
  GnuTLS 3.8.3                                                apt (gnutls-bin), gnutls-serv
  wolfSSL 5.9.4 (2badd22)                                     source, examples/server/server
  Mbed TLS 3.6.7 (36aa375)                                    source, programs/ssl/ssl_server2
  Java JSSE, OpenJDK 21                                       apt, servers/javasrv/NstServer.java
  rustls 0.23 (ring)                                          crates.io, servers/rustlssrv
  BoringSSL, boring 4.22                                      crates.io, servers/boringsrv
  Proxy edges: nginx, HAProxy, Go, rustls and our OpenSSL edge (proxy/cedge/cedge.c)
