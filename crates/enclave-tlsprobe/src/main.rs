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

    let (out, error) = run(&ca_path, &sni, connect, &request_path);
    let _ = std::io::stdout().write_all(&out);
    if let Err(message) = error {
        eprintln!("tlsprobe: {message}");
        std::process::exit(1);
    }
}

/// Probe once, returning whatever response arrived plus the failure.
/// Misuse exits 2 from `usage`; runtime failures print here and exit
/// 1 with any partial response already on stdout — never a panic.
fn run(
    ca_path: &str,
    sni: &str,
    connect: std::net::SocketAddr,
    request_path: &str,
) -> (Vec<u8>, Result<(), String>) {
    let fail = |message: String| (Vec::new(), Err(message));
    let mut roots = rustls::RootCertStore::empty();
    let ca_pem = match std::fs::read(ca_path) {
        Ok(pem) => pem,
        Err(error) => return fail(format!("cannot read CA {ca_path}: {error}")),
    };
    let mut cursor = std::io::BufReader::new(&ca_pem[..]);
    let certs: Vec<_> = match rustls_pemfile::certs(&mut cursor).collect::<Result<_, _>>() {
        Ok(certs) => certs,
        Err(error) => return fail(format!("cannot parse CA {ca_path}: {error}")),
    };
    roots.add_parsable_certificates(certs);

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = match rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    {
        Ok(builder) => builder.with_root_certificates(roots).with_no_client_auth(),
        Err(error) => return fail(format!("bad TLS versions: {error:?}")),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_name = match rustls::pki_types::ServerName::try_from(sni.to_string()) {
        Ok(name) => name,
        Err(_) => return fail(format!("bad SNI {sni:?}")),
    };
    let conn = match rustls::ClientConnection::new(Arc::new(config), server_name) {
        Ok(conn) => conn,
        Err(error) => return fail(format!("cannot start handshake: {error:?}")),
    };
    let sock = match TcpStream::connect(connect) {
        Ok(sock) => sock,
        Err(error) => return fail(format!("cannot connect to {connect}: {error}")),
    };
    sock.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .ok();
    let mut tls = rustls::StreamOwned::new(conn, sock);

    let request = if request_path == "-" {
        let mut request = Vec::new();
        if std::io::stdin().read_to_end(&mut request).is_err() {
            return fail("cannot read request from stdin".to_string());
        }
        request
    } else {
        match std::fs::read(request_path) {
            Ok(request) => request,
            Err(error) => return fail(format!("cannot read request {request_path}: {error}")),
        }
    };
    if let Err(error) = tls.write_all(&request) {
        return (Vec::new(), Err(format!("write request: {error}")));
    }
    let mut out = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    (out, Ok(()))
}
