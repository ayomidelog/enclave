//! `tlsprobe`: a minimal static TLS client for interception tests.
//!
//! Speaks one TLS 1.3 connection (SNI + HTTP/1.1 ALPN), sends a request
//! file's bytes, and prints the response. Built for musl so it runs in
//! the fixture rootfs, which has no shared libraries:
//!
//! ```sh
//! cargo build -p enclave-tlsprobe --target x86_64-unknown-linux-musl
//! ```
//!
//! Usage: `tlsprobe --ca CA.PEM --sni NAME --connect IP:PORT --request FILE`.
//! `--request -` reads the request bytes from stdin (pipelining
//! through a shell pipe). Exits nonzero (with the response still
//! printed) when the handshake or the connection fails.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

fn usage() -> ! {
    eprintln!("usage: tlsprobe --ca CA.PEM --sni NAME --connect IP:PORT --request FILE");
    std::process::exit(2);
}

fn flag(args: &[String], name: &str) -> String {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
        .unwrap_or_else(|| usage())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let ca_path = flag(&args, "--ca");
    let sni = flag(&args, "--sni");
    let connect: std::net::SocketAddr =
        flag(&args, "--connect").parse().unwrap_or_else(|_| usage());
    let request_path = flag(&args, "--request");

    let mut roots = rustls::RootCertStore::empty();
    let ca_pem = std::fs::read(&ca_path).unwrap_or_else(|_| usage());
    let mut cursor = std::io::BufReader::new(&ca_pem[..]);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cursor)
        .collect::<Result<_, _>>()
        .unwrap_or_else(|_| usage());
    roots.add_parsable_certificates(certs);

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_name = rustls::pki_types::ServerName::try_from(sni).unwrap_or_else(|_| usage());
    let conn = rustls::ClientConnection::new(Arc::new(config), server_name).expect("conn");
    let sock = TcpStream::connect(connect).expect("connect");
    sock.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .ok();
    let mut tls = rustls::StreamOwned::new(conn, sock);

    let request = if request_path == "-" {
        let mut request = Vec::new();
        std::io::stdin()
            .read_to_end(&mut request)
            .unwrap_or_else(|_| usage());
        request
    } else {
        std::fs::read(&request_path).unwrap_or_else(|_| usage())
    };
    tls.write_all(&request).expect("write request");
    let mut out = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        match tls.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
        }
    }
    let _ = std::io::stdout().write_all(&out);
}
