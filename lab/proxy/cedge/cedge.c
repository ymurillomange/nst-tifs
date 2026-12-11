/*
 * cedge.c - OpenSSL 3.0 edge on 127.0.0.1:8805 (HTTP/1.1), one tenant per server name
 * factors with respect to the base tenant (default stateless tickets of OpenSSL):
 *   long: same as base | mode: stateful (SSL_OP_NO_TICKET) | notk: no tickets (SSL_set_num_tickets 0)
 *   zrtt: 0-RTT (SSL_set_max_early_data) | data: fixed tenant metadata in the ticket (SSL_SESSION_set1_ticket_appdata)
 *   dfrd: deferred ticket, issued after the response of the backend and carrying its X-Backend header
 * build: gcc cedge.c -o cedge -lssl -lcrypto     run from cedge/: ./cedge
 */
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

typedef struct {
    const char *sni;
    const char *crt;
    const char *key;
    int backend_port;
    int mode;
    const char *meta;
} tenant_t;
/* mode: 0 base, 1 data in the ticket, 2 deferred ticket, 3 stateful, 4 no tickets, 5 0-RTT */
static tenant_t T[] = {
    {"base.lab", "../certs/base.crt", "../certs/base.key", 9001, 0, NULL},
    {"shop.tenant-with-a-long-name.lab", "../certs/long.crt", "../certs/long.key", 9001, 0, NULL},
    {"mode.lab", "../certs/mode.crt", "../certs/mode.key", 9001, 3, NULL},
    {"notk.lab", "../certs/notk.crt", "../certs/notk.key", 9001, 4, NULL},
    {"zrtt.lab", "../certs/zrtt.crt", "../certs/zrtt.key", 9001, 5, NULL},
    {"data.lab", "../certs/data.crt", "../certs/data.key", 9001, 1, "route=app;cluster=eu-west-1;pool=web;tenant=data"},
    {"dfrd.lab", "../certs/dfrd.crt", "../certs/dfrd.key", 9003, 2, NULL},
};
#define NT (sizeof(T) / sizeof(T[0]))
static int IDX_TENANT, IDX_META;

/* Select tenant configuration by SNI before certificate/ticket parameters are chosen. */
static int sni_cb(SSL *s, int *ad, void *arg) {
    const char *name = SSL_get_servername(s, TLSEXT_NAMETYPE_host_name);
    tenant_t *t = &T[0];
    for (size_t i = 0; i < NT; i++) {
        if (name && !strcasecmp(name, T[i].sni))
            t = &T[i];
    }
    SSL_set_ex_data(s, IDX_TENANT, t);
    SSL_use_certificate_chain_file(s, t->crt);
    SSL_use_PrivateKey_file(s, t->key, SSL_FILETYPE_PEM);
    if (t->mode == 2 || t->mode == 4)
        SSL_set_num_tickets(s, 0);  /* deferred / no tickets */
    if (t->mode == 3)
        SSL_set_options(s, SSL_OP_NO_TICKET);  /* stateful: id + cache */
    if (t->mode == 5)
        SSL_set_max_early_data(s, 16384);  /* 0-RTT */
    return SSL_TLSEXT_ERR_OK;
}

/* called when each ticket is generated to attach per-tenant metadata */
static int gen_cb(SSL *s, void *arg) {
    tenant_t *t = SSL_get_ex_data(s, IDX_TENANT);
    const char *meta = SSL_get_ex_data(s, IDX_META);  /* mode 2: backend response header */
    if (!meta && t)
        meta = t->meta;  /* mode 1: fixed per tenant */
    if (meta)
        SSL_SESSION_set1_ticket_appdata(SSL_get_session(s), meta, strlen(meta));
    return 1;
}

/* session ticket decryption callback handling renewal for rotated/expired tickets */
static SSL_TICKET_RETURN dec_cb(SSL *s, SSL_SESSION *ss, const unsigned char *kn, size_t knl,
                                SSL_TICKET_STATUS st, void *arg) {
    switch (st) {
    case SSL_TICKET_SUCCESS:
        return SSL_TICKET_RETURN_USE;
    case SSL_TICKET_SUCCESS_RENEW:
        return SSL_TICKET_RETURN_USE_RENEW;
    case SSL_TICKET_EMPTY:
    case SSL_TICKET_NO_DECRYPT:
        return SSL_TICKET_RETURN_IGNORE_RENEW;
    default:
        return SSL_TICKET_RETURN_ABORT;
    }
}

static int alpn_cb(SSL *s, const unsigned char **out, unsigned char *outlen, const unsigned char *in,
                   unsigned int inlen, void *arg) {
    static const unsigned char srv[] = "\x08http/1.1";
    if (SSL_select_next_proto((unsigned char **)out, outlen, srv, sizeof(srv) - 1, in, inlen) == OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_OK;
    return SSL_TLSEXT_ERR_NOACK;
}

/* forward one HTTP/1.1 request to the loopback backend and buffer the full response */
static char *backend(int port, const char *req, int reqlen, size_t *rlen) {
    int b = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(b, (struct sockaddr *)&a, sizeof(a)) < 0) {
        close(b);
        return NULL;
    }
    send(b, req, reqlen, 0);
    size_t cap = 1 << 16;
    size_t n = 0;
    char *r = malloc(cap);
    ssize_t k;
    while ((k = recv(b, r + n, cap - n, 0)) > 0) {
        n += k;
        if (n == cap)
            r = realloc(r, cap *= 2);
    }
    close(b);
    *rlen = n;
    return r;
}

static void serve(SSL_CTX *ctx, int fd) {
    SSL *s = SSL_new(ctx);
    SSL_set_fd(s, fd);
    if (SSL_accept(s) <= 0)
        goto done;
    char req[8192];
    int n = SSL_read(s, req, sizeof(req));
    if (n <= 0)
        goto done;
    tenant_t *t = SSL_get_ex_data(s, IDX_TENANT);
    if (!t)
        t = &T[0];
    size_t rlen = 0;
    char *resp = backend(t->backend_port, req, n, &rlen);
    if (!resp)
        goto done;
    SSL_write(s, resp, (int)rlen);
    if (t->mode == 2) {
        /* Deferred-ticket tenant: wait for backend X-Backend header, then emit an explicit NST after sending the HTTP response. */
        static char meta[256] = "backend=?";
        char *h = strstr(resp, "X-Backend: ");
        if (h) {
            char *e = strstr(h, "\r\n");
            size_t l = e ? (size_t)(e - h - 11) : 0;
            if (l > 200)
                l = 200;
            snprintf(meta, sizeof(meta), "backend=%.*s", (int)l, h + 11);
        }
        SSL_set_ex_data(s, IDX_META, meta);
        SSL_new_session_ticket(s);
        SSL_do_handshake(s);
    }
    free(resp);
done:
    SSL_shutdown(s);
    SSL_free(s);
    close(fd);
}

int main(void) {
    signal(SIGCHLD, SIG_IGN);
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_use_certificate_chain_file(ctx, T[0].crt);
    SSL_CTX_use_PrivateKey_file(ctx, T[0].key, SSL_FILETYPE_PEM);
    SSL_CTX_set_tlsext_servername_callback(ctx, sni_cb);
    SSL_CTX_set_session_ticket_cb(ctx, gen_cb, dec_cb, NULL);
    SSL_CTX_set_alpn_select_cb(ctx, alpn_cb, NULL);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
    SSL_CTX_set_session_id_context(ctx, (const unsigned char *)"cedge", 5);
    IDX_TENANT = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    IDX_META = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);

    int l = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(8805)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(l, (struct sockaddr *)&a, sizeof(a)) < 0 || listen(l, 128) < 0) {
        perror("bind");
        return 1;
    }
    for (;;) {
        int c = accept(l, NULL, NULL);
        if (c < 0)
            continue;
        if (fork() == 0) {
            close(l);
            serve(ctx, c);
            _exit(0);
        }
        close(c);
    }
}
