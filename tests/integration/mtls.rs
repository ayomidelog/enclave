//! Mutual TLS over TCP with client certificates mapped to project roles.

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

use enclave_client::{Client, TlsOptions};
use enclave_protocol::frame::FrameType;
use enclave_protocol::ErrorCode;
use serde_json::json;

use super::support::{enclave_binary, prepare_cached_rootfs, root_only, state_dir, TestDaemon};

const ALICE_UID: u32 = 61_001;
const BOB_UID: u32 = 61_002;

#[test]
#[ignore = "requires root privileges and OpenSSL command-line tools"]
fn client_certificates_map_to_project_roles_over_tls() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-mtls");
    let socket_dir = state_dir("enclave-int-mtls-socket");
    let cert_dir = state_dir("enclave-int-mtls-certs");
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
        "--tls-principal",
        "alice=61001",
        "--tls-principal",
        "bob=61002",
    ]);

    let socket = socket_dir.join("manager.sock");
    let admin = Client::new(&socket).with_project("default");
    admin
        .post("/v1/projects", Some(&json!({ "name": "alpha" })))
        .expect("create alpha");
    admin
        .put(
            &format!("/v1/projects/alpha/members/{ALICE_UID}"),
            Some(&json!({ "role": "operator" })),
        )
        .expect("add alice");
    admin
        .put(
            &format!("/v1/projects/alpha/members/{BOB_UID}"),
            Some(&json!({ "role": "viewer" })),
        )
        .expect("add bob");

    let alice = Client::new(&socket)
        .with_project("alpha")
        .with_tls(certs.tls(&bind, "alice"));
    alice
        .get("/v1/sandboxes")
        .expect("operator can list project sandboxes");
    let forbidden = alice
        .put(
            "/v1/projects/alpha/members/61003",
            Some(&json!({ "role": "viewer" })),
        )
        .expect_err("operator cannot manage project roles");
    assert_eq!(
        forbidden.code(),
        Some(ErrorCode::ProjectForbidden),
        "{forbidden}"
    );

    admin
        .with_project("alpha")
        .put(
            "/v1/sandboxes/tls-box",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure alpha sandbox");
    admin
        .with_project("alpha")
        .put(
            "/v1/sandboxes/tls-box/workspaces/app",
            Some(&json!({ "start": true })),
        )
        .expect("ensure alpha workspace");

    let mut exec = alice
        .exec_stream(
            "tls-box",
            "app",
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf tls-stream-ok".to_string(),
            ],
            "/home",
        )
        .expect("open TLS exec stream");
    let exec_output = read_exec(&mut exec);
    assert!(
        String::from_utf8_lossy(&exec_output).contains("tls-stream-ok"),
        "TLS exec stream returned {:?}",
        exec_output
    );

    alice
        .write_file("tls-box", "app", "/home/tls.txt", b"tls-file-ok", true)
        .expect("write file over TLS");
    // Short one-way streams finish before the client's last credit frame, so
    // repeat them to catch a relay that closes instead of half-closing.
    for _ in 0..20 {
        let mut file = alice
            .stream_file("tls-box", "app", "/home/tls.txt", false, 0)
            .expect("open TLS file stream");
        let file_output = read_frames(&mut file);
        assert!(
            String::from_utf8_lossy(&file_output).contains("tls-file-ok"),
            "TLS file stream returned {:?}",
            file_output
        );
    }

    let lease = alice
        .acquire_bound_lease(
            &json!({ "sandbox": "tls-box", "workspace": "app" }),
            "tls-lease",
            60_000,
            &json!({ "workspaces": "keep" }),
        )
        .expect("acquire a TLS bound lease");
    lease.release().expect("release the TLS bound lease");

    let bob = Client::new(&socket)
        .with_project("alpha")
        .with_tls(certs.tls(&bind, "bob"));
    bob.get("/v1/sandboxes").expect("viewer can list sandboxes");
    let denied = bob
        .post("/v1/sandboxes/any/stop", Some(&json!({})))
        .expect_err("viewer cannot stop a sandbox");
    assert_eq!(denied.code(), Some(ErrorCode::ProjectForbidden), "{denied}");

    let output = Command::new(enclave_binary())
        .args([
            "--tls-address",
            &bind,
            "--tls-ca",
            certs.ca.to_str().expect("CA path"),
            "--tls-client-cert",
            certs.root_cert.to_str().expect("root cert path"),
            "--tls-client-key",
            certs.root_key.to_str().expect("root key path"),
            "--tls-server-name",
            "localhost",
            "--json",
            "ping",
        ])
        .output()
        .expect("run the CLI over TLS");
    assert!(
        output.status.success(),
        "CLI TLS ping failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("pong"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );

    admin
        .with_project("alpha")
        .delete("/v1/sandboxes/tls-box")
        .expect("destroy alpha sandbox");
    admin.delete("/v1/projects/alpha").ok();
    drop(daemon);
    let _ = fs::remove_dir_all(socket_dir);
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(cert_dir);
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind a free port")
        .local_addr()
        .expect("read the free port")
        .port()
}

struct Certificates {
    ca: PathBuf,
    server_cert: PathBuf,
    server_key: PathBuf,
    root_cert: PathBuf,
    root_key: PathBuf,
    alice_cert: PathBuf,
    alice_key: PathBuf,
    bob_cert: PathBuf,
    bob_key: PathBuf,
}

impl Certificates {
    fn generate(dir: &Path) -> Self {
        fs::create_dir_all(dir).expect("create certificate directory");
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
        fs::write(
            &server_ext,
            "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
        )
        .expect("write server extensions");
        sign(&ca, &ca_key, &server_csr, &server_cert, &server_ext);

        let root = client_certificate(dir, &ca, &ca_key, "root", "root");
        let alice = client_certificate(dir, &ca, &ca_key, "alice", "alice");
        let bob = client_certificate(dir, &ca, &ca_key, "bob", "bob");
        Self {
            ca,
            server_cert,
            server_key,
            root_cert: root.0,
            root_key: root.1,
            alice_cert: alice.0,
            alice_key: alice.1,
            bob_cert: bob.0,
            bob_key: bob.1,
        }
    }

    fn tls(&self, address: &str, name: &str) -> TlsOptions {
        let (cert, key) = match name {
            "alice" => (&self.alice_cert, &self.alice_key),
            "bob" => (&self.bob_cert, &self.bob_key),
            _ => (&self.root_cert, &self.root_key),
        };
        TlsOptions {
            address: address.to_string(),
            ca: Some(self.ca.clone()),
            cert: Some(cert.clone()),
            key: Some(key.clone()),
            server_name: Some("localhost".to_string()),
        }
    }
}

fn client_certificate(
    dir: &Path,
    ca: &Path,
    ca_key: &Path,
    cn: &str,
    stem: &str,
) -> (PathBuf, PathBuf) {
    let key = dir.join(format!("{stem}.key"));
    let csr = dir.join(format!("{stem}.csr"));
    let cert = dir.join(format!("{stem}.crt"));
    run_openssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        key.to_str().expect("client key path"),
        "-out",
        csr.to_str().expect("client csr path"),
        "-subj",
        &format!("/CN={cn}"),
    ]);
    let ext = dir.join(format!("{stem}.ext"));
    fs::write(&ext, "extendedKeyUsage=clientAuth\n").expect("write client extensions");
    sign(ca, ca_key, &csr, &cert, &ext);
    (cert, key)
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
        "openssl {:?} failed: {}{}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn read_exec(stream: &mut enclave_client::ExecStream) -> Vec<u8> {
    let mut output = Vec::new();
    loop {
        let Some(frame) = stream.read_frame().expect("exec frame") else {
            break;
        };
        match frame.frame_type {
            FrameType::Stdout | FrameType::Stderr => output.extend_from_slice(&frame.payload),
            FrameType::Exit => break,
            FrameType::Error => panic!("exec error: {}", String::from_utf8_lossy(&frame.payload)),
            _ => {}
        }
    }
    output
}

fn read_frames(stream: &mut enclave_client::FrameStream) -> Vec<u8> {
    let mut output = Vec::new();
    loop {
        let Some(frame) = stream.read_frame().expect("stream frame") else {
            break;
        };
        match frame.frame_type {
            FrameType::Stdout | FrameType::Stderr => output.extend_from_slice(&frame.payload),
            FrameType::Exit => break,
            FrameType::Error => panic!("stream error: {}", String::from_utf8_lossy(&frame.payload)),
            _ => {}
        }
    }
    output
}
