// Backend "api" (Go net/http, plain HTTP/1.1) on 127.0.0.1:9001 returning a 1 kB body.
package main

import (
	"net/http"
	"strings"
)

func main() {
	// build a fixed 1 kB response payload
	body := strings.Repeat("a", 1000)
	// serve HTTP/1.1 requests on loopback port 9001 with an X-Backend identifier header
	http.ListenAndServe("127.0.0.1:9001", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "go-api;cluster=eu-west-1")
		w.Write([]byte(body))
	}))
}
