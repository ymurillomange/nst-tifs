// rustls 0.23 (ring) TLS 1.3 server speaking minimal HTTP/2: stateful | stateless | off (no tickets), optional 0-RTT
use std::env;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn main() {
    let a: Vec<String> = env::args().collect();
    let addr = a[1].clone();
    let mode = a[2].clone();
    let early = a.get(3).map(|s| s == "early").unwrap_or(false);

    let certs: Vec<_> = rustls_pemfile::certs(&mut BufReader::new(
        File::open("../certs/site-c.crt").unwrap(),
    ))
    .map(|c| c.unwrap())
    .collect();
    let key = rustls_pemfile::private_key(&mut BufReader::new(
        File::open("../certs/site-c.key").unwrap(),
    ))
    .unwrap()
    .unwrap();

    let mut cfg = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    if mode == "stateless" {
        cfg.ticketer = rustls::crypto::ring::Ticketer::new().unwrap();
    }
    if mode == "off" {
        cfg.send_tls13_tickets = 0;  // no NST: rustls does not resume
    }
    if early {
        cfg.max_early_data_size = 16384;
    }

    let cfg = Arc::new(cfg);
    for s in TcpListener::bind(&addr).unwrap().incoming() {
        let cfg = cfg.clone();
        thread::spawn(move || {
            let mut sock = s.unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(1500))).ok();
            let mut conn = rustls::ServerConnection::new(cfg).unwrap();
            while conn.is_handshaking() {
                if conn.complete_io(&mut sock).is_err() {
                    return;
                }
            }
            let mut tls = rustls::Stream::new(&mut conn, &mut sock);
            // send HTTP/2 server preface: empty SETTINGS frame
            tls.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).ok();
            let mut buf = [0u8; 4096];
            let _ = tls.read(&mut buf);
            // Reply with SETTINGS ACK + HEADERS(:status 200, stream 1) + DATA "ok\n" END_STREAM.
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
