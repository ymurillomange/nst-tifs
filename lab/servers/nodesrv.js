// minimal Node 22 (OpenSSL 3.5) HTTP/2 server; argv: port mode(stateless|stateful)
const http2 = require('http2');
const fs = require('fs');
const { constants } = require('crypto');

const port = parseInt(process.argv[2], 10);
const mode = process.argv[3] || 'stateless';
const opts = {
  key: fs.readFileSync('certs/site-a.key'),
  cert: fs.readFileSync('certs/site-a.crt'),
  minVersion: 'TLSv1.3',
  allowHTTP1: true,
};
if (mode === 'stateful') {
  opts.secureOptions = constants.SSL_OP_NO_TICKET;
}
http2.createSecureServer(opts, (req, res) => {
  res.end('ok\n');
}).listen(port, '127.0.0.1');
