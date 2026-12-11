#!/usr/bin/env python3
"""Backend "blog" (Python http.server, plain HTTP/1.1) on 127.0.0.1:9003: 100 kB body (deferred-ticket tenant)."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# pre-allocate a deterministic 100 kB response payload
BODY = b"c" * 100000


class Handler(BaseHTTPRequestHandler):
    """Minimal HTTP/1.1 request handler returning a static 100 kB body."""

    protocol_version = "HTTP/1.1"

    def do_GET(self):
        """Serve HTTP 200 OK with an X-Backend header consumed by cedge and a 100 kB body."""
        # send status line and identifying backend metadata header
        self.send_response(200)
        self.send_header("X-Backend", "py-blog;cluster=ap-south-1;rack=17;canary=false")
        self.send_header("Content-Length", str(len(BODY)))
        self.send_header("Connection", "close")
        self.end_headers()
        # write the fixed payload directly to the client socket
        self.wfile.write(BODY)

    def log_message(self, *a):
        """Silence default BaseHTTPRequestHandler stderr request logging.

        Args:
            *a: Standard format string and arguments passed by BaseHTTPRequestHandler.
        """
        pass


# start the threaded loopback HTTP server on port 9003
ThreadingHTTPServer(("127.0.0.1", 9003), Handler).serve_forever()
