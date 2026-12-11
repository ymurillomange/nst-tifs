// minimal BoringSSL (via boring crate) TLS 1.3 HTTP/2 server
// argv: addr mode(stateless|noticket) [early]
use boring::ssl::{SslAcceptor, SslFiletype, SslMethod, SslOptions, SslVersion};
use std::env;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn main() {
    let a: Vec<String> = env::args().collect();
    let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    b.set_private_key_file("../certs/site-c.key", SslFiletype::PEM).unwrap();
    b.set_certificate_chain_file("../certs/site-c.crt").unwrap();
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    b.set_alpn_select_callback(|_, _| Ok(b"h2"));
    if a[2] == "noticket" {
        b.set_options(SslOptions::NO_TICKET);
    }
    if a.get(3).map(|x| x == "early").unwrap_or(false) {
        unsafe {
            // Enable 0-RTT so BoringSSL advertises early_data inside emitted NewSessionTickets.
            boring_sys::SSL_CTX_set_early_data_enabled(b.as_ptr(), 1);
        }
    }

    let acc = Arc::new(b.build());
    for s in TcpListener::bind(&a[1]).unwrap().incoming() {
        let acc = acc.clone();
        thread::spawn(move || {
            let sock = s.unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(1500))).ok();
            let mut tls = match acc.accept(sock) {
                Ok(t) => t,
                Err(_) => return,
            };
            // send minimal HTTP/2 server preface (empty SETTINGS) and reply to stream 1 with 200 OK
            tls.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).ok();
            let mut buf = [0u8; 4096];
            let _ = tls.read(&mut buf);
            tls.write_all(&[
                0, 0, 0, 4, 1, 0, 0, 0, 0,
                0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88,
                0, 0, 3, 0, 1, 0, 0, 0, 1, b'o', b'k', b'\n',
            ]).ok();
            let _ = tls.flush();
            let _ = tls.read(&mut buf);
        });
    }
}
