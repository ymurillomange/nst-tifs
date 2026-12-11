// reverse proxy edge in Go 1.24 (crypto/tls + httputil.ReverseProxy) on 127.0.0.1:8803
// per-tenant TLS configs via GetConfigForClient (relative to stateless base tenant):
// long: same as base | mode: stateful (32-byte id + map) | notk: SessionTicketsDisabled
// data: stateless + routing metadata in the ticket (SessionState.Extra)
// note: Go crypto/tls supports neither 0-RTT nor deferred tickets
package main

import (
	"crypto/rand"
	"crypto/tls"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync"
)

func base(n string) *tls.Config {
	c, err := tls.LoadX509KeyPair("../certs/"+n+".crt", "../certs/"+n+".key")
	if err != nil {
		log.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{c},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}
}

func main() {
	t := map[string]*tls.Config{}
	t["base.lab"] = base("base")
	t["shop.tenant-with-a-long-name.lab"] = base("long")

	mode := base("mode")
	var mu sync.Mutex
	store := map[string]*tls.SessionState{}
	mode.WrapSession = func(cs tls.ConnectionState, ss *tls.SessionState) ([]byte, error) {
		id := make([]byte, 32)
		rand.Read(id)
		mu.Lock()
		store[string(id)] = ss
		mu.Unlock()
		return id, nil
	}
	mode.UnwrapSession = func(id []byte, cs tls.ConnectionState) (*tls.SessionState, error) {
		mu.Lock()
		defer mu.Unlock()
		return store[string(id)], nil
	}
	t["mode.lab"] = mode

	notk := base("notk")
	notk.SessionTicketsDisabled = true
	t["notk.lab"] = notk

	data := base("data")
	// Embed per-tenant routing metadata inside encrypted stateless tickets via SessionState.Extra.
	meta := []byte("route=app;cluster=eu-west-1;pool=web;tenant=data")
	data.WrapSession = func(cs tls.ConnectionState, ss *tls.SessionState) ([]byte, error) {
		ss.Extra = append(ss.Extra, meta)
		return data.EncryptTicket(cs, ss)
	}
	data.UnwrapSession = func(b []byte, cs tls.ConnectionState) (*tls.SessionState, error) {
		return data.DecryptTicket(b, cs)
	}
	t["data.lab"] = data

	front := base("base")
	// dispatch to tenant-specific TLS config using the ClientHello SNI
	front.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if c, ok := t[h.ServerName]; ok {
			return c, nil
		}
		return t["base.lab"], nil
	}
	u, _ := url.Parse("http://127.0.0.1:9001")
	srv := &http.Server{
		Addr:      "127.0.0.1:8803",
		TLSConfig: front,
		Handler:   httputil.NewSingleHostReverseProxy(u),
	}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
