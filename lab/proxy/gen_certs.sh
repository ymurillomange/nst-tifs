#!/bin/bash
# Generate self-signed ECDSA P-256 certificates for every tenant listed in tenants.txt (written to proxy/certs/).
# Only called automatically when proxy/certs/base.crt does not exist yet.
cd "$(dirname "$0")"
mkdir -p certs
# build both .crt/.key pairs and concatenated .pem bundles (HAProxy expects a single PEM)
grep -v '^#' tenants.txt | while read t sni rest; do
    openssl req -x509 -nodes -days 365 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -keyout "certs/$t.key" -out "certs/$t.crt" -subj "/CN=$sni" -addext "subjectAltName=DNS:$sni" 2>/dev/null
    cat "certs/$t.crt" "certs/$t.key" > "certs/$t.pem"
done
echo "certificates ready"
