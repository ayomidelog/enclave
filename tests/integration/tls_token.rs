//! Bearer tokens authenticate TLS connections without client certificates.
//!
//! The listener is started twice: once token-only (no client CA at all) and
//! once with a client CA configured, where a peer that offers no certificate
//! still authenticates with a token. Both modes accept a valid token, bind
//! tokens to their project, reject missing, wrong, expired, and revoked
//! tokens, stamp the token identity onto the audit entry, and serve the CLI
//! through `--tls-token-file`.

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

use enclave_client::{Client, TlsOptions};
use enclave_protocol::ErrorCode;
use serde_json::json;

use super::support::{enclave_binary, prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and OpenSSL command-line tools"]
fn tokens_authenticate_a_token_only_tls_listener() {
    if !root_only() {
        return;
    }
    run_token_cases(false);
}

#[test]
#[ignore = "requires root privileges and OpenSSL command-line tools"]
fn tokens_authenticate_alongside_client_certificates() {
    if !root_only() {
        return;
    }
    run_token_cases(true);
}

fn run_token_cases(with_client_ca: bool) {
    let tag = if with_client_ca {
        "mixed"
    } else {
        "token-only"
    };
    let state = state_dir(&format!("enclave-int-tls-token-{tag}"));
    let socket_dir = state_dir(&format!("enclave-int-tls-token-{tag}-socket"));
    let cert_dir = state_dir(&format!("enclave-int-tls-token-{tag}-certs"));
    let certs = Certificates::generate(&cert_dir);
    prepare_cached_rootfs(&state, "bookworm");
    let port = free_port();
    let bind = format!("127.0.0.1:{port}");

    let mut args = vec![
        "--tls-bind".to_string(),
        bind.clone(),
        "--tls-cert".to_string(),
        certs
            .server_cert
            .to_str()
            .expect("server cert path")
            .to_string(),
        "--tls-key".to_string(),
        certs
            .server_key
            .to_str()
            .expect("server key path")
            .to_string(),
    ];
    if with_client_ca {
        args.extend([
            "--tls-client-ca".to_string(),
            certs.ca.to_str().expect("client CA path").to_string(),
        ]);
    }
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start_with_args(&borrowed);

    let socket = socket_dir.join("manager.sock");
    let admin = Client::new(&socket).with_project("default");
    admin
        .post("/v1/projects", Some(&json!({ "name": "alpha" })))
        .expect("create alpha");
    admin
        .post("/v1/projects", Some(&json!({ "name": "beta" })))
        .expect("create beta");

    let open = mint(&state, "open", None, None);
    let alpha = mint(&state, "alpha-ci", Some("alpha"), None);
    let dead = mint(&state, "dead", None, Some(0));

    let tls = || TlsOptions {
        address: bind.clone(),
        ca: Some(certs.ca.clone()),
        cert: None,
        key: None,
        server_name: Some("localhost".to_string()),
    };
    let remote = Client::new(&socket)
        .with_project("default")
        .with_tls(tls())
        .with_token(&open.secret);
    remote
        .get("/v1/sandboxes")
        .expect("a valid token lists sandboxes");

    let missing = Client::new(&socket).with_project("default").with_tls(tls());
    let denied = missing
        .get("/v1/sandboxes")
        .expect_err("a missing token is rejected");
    assert_eq!(denied.code(), Some(ErrorCode::Unauthenticated), "{denied}");

    let wrong = Client::new(&socket)
        .with_project("default")
        .with_tls(tls())
        .with_token("enk_bogus");
    let denied = wrong
        .get("/v1/sandboxes")
        .expect_err("a wrong token is rejected");
    assert_eq!(denied.code(), Some(ErrorCode::Unauthenticated), "{denied}");

    let expired = Client::new(&socket)
        .with_project("default")
        .with_tls(tls())
        .with_token(&dead.secret);
    let denied = expired
        .get("/v1/sandboxes")
        .expect_err("an expired token is rejected");
    assert_eq!(denied.code(), Some(ErrorCode::Unauthenticated), "{denied}");

    let bound = Client::new(&socket)
        .with_project("alpha")
        .with_tls(tls())
        .with_token(&alpha.secret);
    bound
        .get("/v1/sandboxes")
        .expect("a project token reaches its own project");
    let crossing = Client::new(&socket)
        .with_project("beta")
        .with_tls(tls())
        .with_token(&alpha.secret);
    let denied = crossing
        .get("/v1/sandboxes")
        .expect_err("a project token cannot cross projects");
    assert_eq!(denied.code(), Some(ErrorCode::ProjectForbidden), "{denied}");

    remote
        .post("/v1/projects", Some(&json!({ "name": "tokenprobe" })))
        .expect("a token creates a project");
    let entries: Vec<serde_json::Value> = admin
        .get("/v1/audit?action=project.create")
        .expect("read audit")
        .as_array()
        .expect("audit list")
        .clone();
    let entry = entries.iter().find(|entry| {
        entry["result"] == "succeeded"
            && entry["details"]["remote_subject"] == format!("token:{}", open.id)
    });
    assert!(
        entry.is_some(),
        "the token call is audited with its subject: {entries:?}"
    );
    admin
        .delete("/v1/projects/tokenprobe")
        .expect("delete the probe project");

    let token_file = cert_dir.join("token.txt");
    fs::write(&token_file, format!("{}\n", open.secret)).expect("write the token file");
    let output = Command::new(enclave_binary())
        .args([
            "--tls-address",
            &bind,
            "--tls-ca",
            certs.ca.to_str().expect("CA path"),
            "--tls-token-file",
            token_file.to_str().expect("token path"),
            "--tls-server-name",
            "localhost",
            "--json",
            "ping",
        ])
        .output()
        .expect("run the CLI over TLS with a token");
    assert!(
        output.status.success(),
        "CLI token ping failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("pong"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );

    revoke(&state, &open.id);
    let denied = remote
        .get("/v1/sandboxes")
        .expect_err("a revoked token is rejected");
    assert_eq!(denied.code(), Some(ErrorCode::Unauthenticated), "{denied}");

    admin.delete("/v1/projects/alpha").ok();
    admin.delete("/v1/projects/beta").ok();
    drop(daemon);
    let _ = fs::remove_dir_all(socket_dir);
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(cert_dir);
}

struct Minted {
    id: String,
    secret: String,
}

fn mint(state: &Path, name: &str, project: Option<&str>, ttl_secs: Option<u64>) -> Minted {
    let mut args = vec![
        "--json".to_string(),
        "auth".to_string(),
        "token".to_string(),
        "create".to_string(),
        "--state-dir".to_string(),
        state.to_str().expect("state path").to_string(),
        "--user".to_string(),
        "0".to_string(),
        "--name".to_string(),
        name.to_string(),
    ];
    if let Some(project) = project {
        args.extend(["--project".to_string(), project.to_string()]);
    }
    if let Some(ttl) = ttl_secs {
        args.extend(["--ttl-secs".to_string(), ttl.to_string()]);
    }
    let output = Command::new(enclave_binary())
        .args(&args)
        .output()
        .expect("mint a token");
    assert!(
        output.status.success(),
        "token create failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let minted: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse the minted token");
    Minted {
        id: minted["data"]["id"].as_str().expect("token id").to_string(),
        secret: minted["data"]["token"]
            .as_str()
            .expect("token value")
            .to_string(),
    }
}

fn revoke(state: &Path, id: &str) {
    let output = Command::new(enclave_binary())
        .args([
            "--json",
            "auth",
            "token",
            "revoke",
            "--state-dir",
            state.to_str().expect("state path"),
            "--user",
            "0",
            id,
        ])
        .output()
        .expect("revoke a token");
    assert!(
        output.status.success(),
        "token revoke failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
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
        let serial = ca.with_extension("srl");
        let mut args = vec![
            "x509",
            "-req",
            "-in",
            server_csr.to_str().expect("csr path"),
            "-CA",
            ca.to_str().expect("CA path"),
            "-CAkey",
            ca_key.to_str().expect("CA key path"),
            "-out",
            server_cert.to_str().expect("cert path"),
            "-days",
            "1",
            "-extfile",
            server_ext.to_str().expect("extension path"),
        ];
        if serial.exists() {
            args.extend(["-CAserial", serial.to_str().expect("serial path")]);
        } else {
            args.push("-CAcreateserial");
        }
        run_openssl(&args);
        Self {
            ca,
            server_cert,
            server_key,
        }
    }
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
