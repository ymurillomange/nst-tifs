// minimal Go crypto/tls + net/http (HTTP/2) server with stateless (default), stateful, or off tickets
package main

import (
	"crypto/rand"
	"crypto/tls"
	"flag"
	"log"
	"net/http"
	"sync"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8461", "listen address")
	mode := flag.String("mode", "stateless", "stateless|stateful|off")
	cert := flag.String("cert", "../certs/site-c.crt", "")
	key := flag.String("key", "../certs/site-c.key", "")
	flag.Parse()

	kp, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{kp},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	switch *mode {
	case "off":
		cfg.SessionTicketsDisabled = true
	case "stateful":
		// Replace Go's default stateless ticket encryption with random 32-byte session IDs kept in an in-memory map.
		var mu sync.Mutex
		store := map[string]*tls.SessionState{}
		cfg.WrapSession = func(cs tls.ConnectionState, ss *tls.SessionState) ([]byte, error) {
			id := make([]byte, 32)
			rand.Read(id)
			mu.Lock()
			store[string(id)] = ss
			mu.Unlock()
			return id, nil
		}
		cfg.UnwrapSession = func(id []byte, cs tls.ConnectionState) (*tls.SessionState, error) {
			mu.Lock()
			defer mu.Unlock()
			return store[string(id)], nil
		}
	}
	srv := &http.Server{
		Addr:      *addr,
		TLSConfig: cfg,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("ok\n"))
		}),
	}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
