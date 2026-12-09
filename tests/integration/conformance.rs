//! The language-neutral v1 conformance fixtures against a live daemon.
//!
//! The fixtures run twice: once over the Unix socket and once over mutual
//! TLS, through the same raw request bytes. The TLS leg uses its own minimal
//! rustls client rather than the SDK so the suite stays an independent
//! implementation of the protocol.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use enclave_protocol::frame::{Frame, FrameType};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{json, Value};

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and the daemon socket"]
fn conformance_fixtures_pass_against_a_live_daemon() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-conformance");
    let socket_dir = state_dir("enclave-conformance-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let endpoint = Endpoint::Unix(socket_dir.join("manager.sock"));
    run_all_fixtures(&endpoint);
    drop(daemon);
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and OpenSSL command-line tools"]
fn conformance_fixtures_pass_over_mutual_tls() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-conformance-tls");
    let socket_dir = state_dir("enclave-conformance-tls-socket");
    let cert_dir = state_dir("enclave-conformance-tls-certs");
    let certs = Certificates::generate(&cert_dir);
    prepare_cached_rootfs(&state, "bookworm");
    let port = free_port();
    let bind = format!("127.0.0.1:{port}");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start_with_args(&[
        "--tls-bind",
        &bind,
        "--tls-cert",
        certs.server_cert.to_str().expect("server cert path"),
        "--tls-key",
        certs.server_key.to_str().expect("server key path"),
        "--tls-client-ca",
        certs.ca.to_str().expect("client CA path"),
        "--tls-principal",
        "root=0",
    ]);
    let endpoint = Endpoint::Tls(TlsEndpoint {
        address: bind,
        ca: certs.ca.clone(),
        cert: certs.client_cert.clone(),
        key: certs.client_key.clone(),
        server_name: "localhost".to_string(),
    });
    run_all_fixtures(&endpoint);
    drop(daemon);
    let _ = std::fs::remove_dir_all(socket_dir);
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(cert_dir);
}

/// Either transport the fixtures can run over.
enum Endpoint {
    Unix(PathBuf),
    Tls(TlsEndpoint),
}

struct TlsEndpoint {
    address: String,
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    server_name: String,
}

/// One connection's byte stream on either transport.
enum Stream {
    Unix(UnixStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.read(buffer),
            Self::Tls(stream) => stream.read(buffer),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.write(buffer),
            Self::Tls(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Unix(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

impl Stream {
    fn connect(endpoint: &Endpoint) -> Self {
        match endpoint {
            Endpoint::Unix(path) => Self::Unix(UnixStream::connect(path).expect("connect daemon")),
            Endpoint::Tls(tls) => Self::Tls(Box::new(tls_connect(tls))),
        }
    }

    fn set_timeouts(&self, timeout: Duration) {
        match self {
            Self::Unix(stream) => {
                stream
                    .set_read_timeout(Some(timeout))
                    .expect("read timeout");
                stream
                    .set_write_timeout(Some(timeout))
                    .expect("write timeout");
            }
            Self::Tls(stream) => {
                stream
                    .sock
                    .set_read_timeout(Some(timeout))
                    .expect("read timeout");
                stream
                    .sock
                    .set_write_timeout(Some(timeout))
                    .expect("write timeout");
            }
        }
    }
}

/// A minimal TLS 1.3 client for the suite: strict server verification and
/// a client certificate, like any remote caller.
fn tls_connect(tls: &TlsEndpoint) -> StreamOwned<ClientConnection, TcpStream> {
    let reader = BufReader::new(File::open(&tls.ca).expect("open TLS CA"));
    let ca = CertificateDer::pem_reader_iter(reader)
        .collect::<Result<Vec<_>, _>>()
        .expect("read TLS CA");
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(ca);
    assert!(added > 0, "TLS CA holds no usable certificates");
    let reader = BufReader::new(File::open(&tls.cert).expect("open TLS client cert"));
    let certs = CertificateDer::pem_reader_iter(reader)
        .collect::<Result<Vec<_>, _>>()
        .expect("read TLS client cert");
    let reader = BufReader::new(File::open(&tls.key).expect("open TLS client key"));
    let key = PrivateKeyDer::from_pem_reader(reader).expect("read TLS client key");
    let config = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .expect("valid TLS client identity");
    let server_name = ServerName::try_from(tls.server_name.clone()).expect("valid TLS server name");
    let tcp = TcpStream::connect(&tls.address).expect("connect TLS daemon");
    tcp.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("TLS read timeout");
    tcp.set_write_timeout(Some(Duration::from_secs(10)))
        .expect("TLS write timeout");
    let mut stream = StreamOwned::new(
        ClientConnection::new(Arc::new(config), server_name).expect("start TLS"),
        tcp,
    );
    while stream.conn.is_handshaking() {
        let StreamOwned { conn, sock } = &mut stream;
        conn.complete_io(sock).expect("TLS handshake");
    }
    stream
}

fn run_all_fixtures(endpoint: &Endpoint) {
    let fixtures_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/v1");
    let mut fixtures = std::fs::read_dir(&fixtures_dir)
        .expect("read conformance fixtures")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
        .collect::<Vec<_>>();
    fixtures.sort();

    for fixture in fixtures {
        let fixture_value: Value =
            serde_json::from_slice(&std::fs::read(&fixture).expect("read fixture"))
                .expect("parse fixture");
        let mut variables = BTreeMap::new();
        match fixture_value.get("steps").and_then(Value::as_array) {
            Some(steps) => {
                for step in steps {
                    run_step(endpoint, step, &mut variables, &fixture);
                }
            }
            None => run_step(endpoint, &fixture_value, &mut variables, &fixture),
        }
    }
}

fn run_step(
    endpoint: &Endpoint,
    step: &Value,
    variables: &mut BTreeMap<String, String>,
    fixture: &Path,
) {
    if let Some(events) = step.get("events") {
        run_event_step(endpoint, events, variables, fixture);
        return;
    }
    if let Some(frames) = step.get("frames") {
        run_frame_step(endpoint, frames, fixture);
        return;
    }
    let request = substitute(step.get("request").expect("request"), variables);
    let (status, body) = send(endpoint, &request);
    let expect = step.get("expect").expect("expect");
    assert_eq!(
        status,
        expect["status"].as_u64().expect("status") as u16,
        "{} returned {body}",
        fixture.display()
    );
    if let Some(json) = expect.get("json").and_then(Value::as_object) {
        for (path, expected) in json {
            let expected = substitute(expected, variables);
            let actual = lookup(&body, path);
            assert_eq!(
                actual,
                Some(&expected),
                "{}: property {path} was {actual:?}, expected {expected}",
                fixture.display()
            );
        }
    }
    if let Some(contains) = expect.get("contains").and_then(Value::as_object) {
        for (path, expected) in contains {
            let value = lookup(&body, path).unwrap_or_else(|| {
                panic!("{}: contains path {path} was missing", fixture.display())
            });
            let expected = substitute(expected, variables);
            let expected = expected.as_str().expect("contains expectation");
            let found = match value {
                Value::Array(items) => items.iter().any(|item| item.to_string().contains(expected)),
                other => other.to_string().contains(expected),
            };
            assert!(
                found,
                "{}: {path} did not contain {expected:?}: {value}",
                fixture.display()
            );
        }
    }
    if let Some(capture) = step.get("capture").and_then(Value::as_object) {
        for (name, path) in capture {
            let path = path.as_str().expect("capture path");
            let value = lookup(&body, path).unwrap_or_else(|| {
                panic!("{}: capture path {path} was missing", fixture.display())
            });
            variables.insert(
                name.clone(),
                value
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| value.to_string()),
            );
        }
    }
}

fn run_event_step(
    endpoint: &Endpoint,
    events: &Value,
    variables: &mut BTreeMap<String, String>,
    fixture: &Path,
) {
    let path = events["path"].as_str().expect("events path");
    let timeout = Duration::from_millis(events["timeout_ms"].as_u64().unwrap_or(10_000));
    let deadline = Instant::now() + timeout;
    let mut stream = Stream::connect(endpoint);
    stream.set_timeouts(Duration::from_millis(200));
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: enclave\r\nEnclave-Protocol: 1\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .expect("write event request");
    if let Some(trigger) = events.get("trigger") {
        run_step(endpoint, trigger, variables, fixture);
    }
    let expected = events["expect"]
        .as_array()
        .expect("event expectations")
        .iter()
        .map(|value| {
            let value = substitute(value, variables);
            value.as_str().expect("event marker").to_string()
        })
        .collect::<Vec<_>>();
    let mut text = String::new();
    let mut buffer = [0_u8; 4096];
    loop {
        if expected.iter().all(|marker| text.contains(marker)) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{}: event stream did not contain {:?}: {text}",
            fixture.display(),
            expected
        );
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => text.push_str(&String::from_utf8_lossy(&buffer[..read])),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) => panic!("{}: read event stream: {error}", fixture.display()),
        }
    }
    for marker in expected {
        assert!(
            text.contains(&marker),
            "{}: event stream did not contain {marker:?}: {text}",
            fixture.display()
        );
    }
}

fn run_frame_step(endpoint: &Endpoint, frames: &Value, fixture: &Path) {
    let sandbox = frames["sandbox"].as_str().expect("frames sandbox");
    let workspace = frames["workspace"].as_str().expect("frames workspace");
    let body = json!({
        "argv": frames["argv"].clone(),
        "cwd": frames.get("cwd").and_then(Value::as_str).unwrap_or("/home"),
    });
    let path = format!("/v1/sandboxes/{sandbox}/workspaces/{workspace}/exec/stream");
    let timeout = Duration::from_millis(frames["timeout_ms"].as_u64().unwrap_or(10_000));
    let mut stream = Stream::connect(endpoint);
    stream.set_timeouts(timeout);
    let raw_body = body.to_string();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: enclave\r\nUpgrade: enclave-stream/1\r\nConnection: Upgrade\r\nContent-Length: {}\r\n\r\n{}",
        raw_body.len(),
        raw_body
    );
    stream
        .write_all(request.as_bytes())
        .expect("write frame request");
    let mut header = Vec::new();
    let mut byte = [0_u8; 1];
    while !header.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).expect("read frame headers");
        header.push(byte[0]);
        assert!(header.len() < 64 * 1024, "frame headers too large");
    }
    let header_text = String::from_utf8_lossy(&header);
    assert!(
        header_text.contains("101"),
        "{}: frame upgrade was rejected: {header_text}",
        fixture.display()
    );

    if let Some(stdin) = frames.get("stdin").and_then(Value::as_str) {
        Frame::new(FrameType::Stdin, stdin.as_bytes().to_vec())
            .encode(&mut stream)
            .expect("stdin frame");
        Frame::new(FrameType::Stdin, Vec::new())
            .encode(&mut stream)
            .expect("stdin eof");
    }

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = loop {
        let frame = Frame::decode(&mut stream)
            .expect("decode frame")
            .expect("frame before exit");
        match frame.frame_type {
            FrameType::Stdout => stdout.extend_from_slice(&frame.payload),
            FrameType::Stderr => stderr.extend_from_slice(&frame.payload),
            FrameType::Exit => {
                break serde_json::from_slice::<Value>(&frame.payload).expect("exit payload");
            }
            FrameType::Error => panic!(
                "{}: frame error: {}",
                fixture.display(),
                String::from_utf8_lossy(&frame.payload)
            ),
            _ => {}
        }
    };
    let expected_exit = frames["expect_exit"].as_i64().unwrap_or(0);
    assert_eq!(
        exit["exit_code"].as_i64(),
        Some(expected_exit),
        "{}: {exit}",
        fixture.display()
    );
    if let Some(expected) = frames.get("expect_stdout").and_then(Value::as_str) {
        let stdout = String::from_utf8_lossy(&stdout);
        assert!(
            stdout.contains(expected),
            "{}: stdout did not contain {expected:?}: {stdout}",
            fixture.display()
        );
    }
    if let Some(expected) = frames.get("expect_stderr").and_then(Value::as_str) {
        let stderr = String::from_utf8_lossy(&stderr);
        assert!(
            stderr.contains(expected),
            "{}: stderr did not contain {expected:?}: {stderr}",
            fixture.display()
        );
    }
}

fn substitute(value: &Value, variables: &BTreeMap<String, String>) -> Value {
    match value {
        Value::String(text) => {
            let mut text = text.clone();
            for (name, replacement) in variables {
                text = text.replace(&format!("{{{{{name}}}}}"), replacement);
            }
            Value::String(text)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| substitute(item, variables))
                .collect(),
        ),
        Value::Object(object) => Value::Object(
            object
                .iter()
                .map(|(key, value)| (key.clone(), substitute(value, variables)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn send(endpoint: &Endpoint, request: &Value) -> (u16, Value) {
    let mut stream = Stream::connect(endpoint);
    stream.set_timeouts(Duration::from_secs(10));
    let method = request["method"].as_str().expect("method");
    let path = request["path"].as_str().expect("path");
    let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: enclave\r\n");
    if let Some(headers) = request["headers"].as_object() {
        for (name, value) in headers {
            raw.push_str(&format!(
                "{name}: {}\r\n",
                value.as_str().unwrap_or_default()
            ));
        }
    }
    let body = request["body"].to_string();
    let body = if request.get("body").is_some_and(|value| !value.is_null()) {
        &body
    } else {
        ""
    };
    raw.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    raw.push_str(body);
    stream.write_all(raw.as_bytes()).expect("write request");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("read response");
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response headers");
    let headers = String::from_utf8_lossy(&response[..split]);
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse().ok())
        .expect("response status");
    let body = serde_json::from_slice(&response[split + 4..]).expect("response JSON");
    (status, body)
}

fn lookup<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = value;
    for segment in path.split('.') {
        current = if let Ok(index) = segment.parse::<usize>() {
            current.get(index)?
        } else {
            current.get(segment)?
        };
    }
    Some(current)
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind a free port")
        .local_addr()
        .expect("read the free port")
        .port()
}

struct Certificates {
    ca: PathBuf,
    server_cert: PathBuf,
    server_key: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
}

impl Certificates {
    fn generate(dir: &Path) -> Self {
        std::fs::create_dir_all(dir).expect("create certificate directory");
        let ca_key = dir.join("ca.key");
        let ca = dir.join("ca.crt");
        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            ca_key.to_str().expect("CA key path"),
            "-out",
            ca.to_str().expect("CA path"),
            "-days",
            "1",
            "-subj",
            "/CN=Enclave Test CA",
        ]);

        let server_key = dir.join("server.key");
        let server_csr = dir.join("server.csr");
        let server_cert = dir.join("server.crt");
        run_openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            server_key.to_str().expect("server key path"),
            "-out",
            server_csr.to_str().expect("server csr path"),
            "-subj",
            "/CN=localhost",
        ]);
        let server_ext = dir.join("server.ext");
        std::fs::write(
            &server_ext,
            "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
        )
        .expect("write server extensions");
        sign(&ca, &ca_key, &server_csr, &server_cert, &server_ext);

        let client_key = dir.join("client.key");
        let client_csr = dir.join("client.csr");
        let client_cert = dir.join("client.crt");
        run_openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            client_key.to_str().expect("client key path"),
            "-out",
            client_csr.to_str().expect("client csr path"),
            "-subj",
            "/CN=root",
        ]);
        let client_ext = dir.join("client.ext");
        std::fs::write(&client_ext, "extendedKeyUsage=clientAuth\n")
            .expect("write client extensions");
        sign(&ca, &ca_key, &client_csr, &client_cert, &client_ext);
        Self {
            ca,
            server_cert,
            server_key,
            client_cert,
            client_key,
        }
    }
}

fn sign(ca: &Path, ca_key: &Path, csr: &Path, cert: &Path, ext: &Path) {
    let serial = ca.with_extension("srl");
    let mut args = vec![
        "x509",
        "-req",
        "-in",
        csr.to_str().expect("csr path"),
        "-CA",
        ca.to_str().expect("CA path"),
        "-CAkey",
        ca_key.to_str().expect("CA key path"),
        "-out",
        cert.to_str().expect("cert path"),
        "-days",
        "1",
        "-extfile",
        ext.to_str().expect("extension path"),
    ];
    if serial.exists() {
        args.extend(["-CAserial", serial.to_str().expect("serial path")]);
    } else {
        args.push("-CAcreateserial");
    }
    run_openssl(&args);
}

fn run_openssl(args: &[&str]) {
    let output = Command::new("openssl")
        .args(args)
        .output()
        .expect("run openssl");
    assert!(
        output.status.success(),
        "openssl {args:?} failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
