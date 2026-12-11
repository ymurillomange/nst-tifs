// rustls 0.23 edge on 127.0.0.1:8804 (HTTP/1.1) selecting ServerConfig by SNI via rustls::server::Acceptor
// factors relative to base (stateful, rustls default):
// long: same as base | mode: stateless (Ticketer) | notk: send_tls13_tickets = 0 | zrtt: stateful + 0-RTT
use rustls::server::{Acceptor, ServerConfig};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn config(n: &str, mode: &str) -> Arc<ServerConfig> {
    let certs: Vec<_> = rustls_pemfile::certs(&mut BufReader::new(
        File::open(format!("../certs/{n}.crt")).unwrap(),
    ))
    .map(|c| c.unwrap())
    .collect();
    let key = rustls_pemfile::private_key(&mut BufReader::new(
        File::open(format!("../certs/{n}.key")).unwrap(),
    ))
    .unwrap()
    .unwrap();
    let mut c = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    match mode {
        "stateless" => c.ticketer = rustls::crypto::ring::Ticketer::new().unwrap(),
        "off" => c.send_tls13_tickets = 0,
        "0rtt" => c.max_early_data_size = 16384,
        _ => {}
    }
    Arc::new(c)
}

fn main() {
    let mut t: HashMap<String, Arc<ServerConfig>> = HashMap::new();
    t.insert("base.lab".into(), config("base", "stateful"));
    t.insert("shop.tenant-with-a-long-name.lab".into(), config("long", "stateful"));
    t.insert("mode.lab".into(), config("mode", "stateless"));
    t.insert("notk.lab".into(), config("notk", "off"));
    t.insert("zrtt.lab".into(), config("zrtt", "0rtt"));
    let t = Arc::new(t);

    for s in TcpListener::bind("127.0.0.1:8804").unwrap().incoming() {
        let t = t.clone();
        thread::spawn(move || {
            let mut sock = s.unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(2000))).ok();
            let mut acc = Acceptor::default();
            // Buffer incoming ClientHello bytes until Acceptor finishes parsing SNI and picks the tenant ServerConfig.
            let accepted = loop {
                if acc.read_tls(&mut sock).is_err() {
                    return;
                }
                match acc.accept() {
                    Ok(Some(a)) => break a,
                    Ok(None) => continue,
                    Err(_) => return,
                }
            };
            let sni = accepted.client_hello().server_name().unwrap_or("base.lab").to_string();
            let cfg = t.get(&sni).cloned().unwrap_or_else(|| t["base.lab"].clone());
            let mut conn = match accepted.into_connection(cfg) {
                Ok(c) => c,
                Err(_) => return,
            };
            while conn.is_handshaking() {
                if conn.complete_io(&mut sock).is_err() {
                    return;
                }
            }
            let mut tls = rustls::Stream::new(&mut conn, &mut sock);
            let mut req = vec![0u8; 8192];
            let n = match tls.read(&mut req) {
                Ok(n) => n,
                Err(_) => return,
            };
            let mut be = match TcpStream::connect("127.0.0.1:9001") {
                Ok(b) => b,
                Err(_) => return,
            };
            be.write_all(&req[..n]).ok();
            let mut resp = Vec::new();
            be.read_to_end(&mut resp).ok();
            tls.write_all(&resp).ok();
            tls.flush().ok();
            tls.conn.send_close_notify();
            let _ = tls.conn.complete_io(tls.sock);
        });
    }
}
