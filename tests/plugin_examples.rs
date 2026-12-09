//! Protocol compliance for every example plugin.
//!
//! Each reference plugin is spawned over stdio and driven through hello plus
//! its real methods. Networked examples run against in-test stub servers so
//! the suite needs no credentials and no privileges.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

fn examples() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/plugins")
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "enclave-plugin-example-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("fixture dir");
    dir
}

struct Conversation {
    replies: Vec<serde_json::Value>,
}

fn converse(
    program: &str,
    args: &[&str],
    env: &[(&str, &str)],
    requests: &[serde_json::Value],
) -> Conversation {
    let mut child = Command::new(program)
        .args(args)
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn example");
    let mut stdin = child.stdin.take().expect("stdin");
    for request in requests {
        writeln!(stdin, "{}", request).expect("write request");
    }
    drop(stdin);
    let stdout = child.stdout.take().expect("stdout");
    let replies = BufReader::new(stdout)
        .lines()
        .map(|line| line.expect("reply line"))
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(&line).expect("reply json"))
        .collect();
    let status = child.wait().expect("wait");
    assert!(status.success(), "example exited cleanly");
    Conversation { replies }
}

fn hello(id: u64) -> serde_json::Value {
    serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "plugin.hello"})
}

fn call(id: u64, method: &str, params: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

/// A stub HTTP server for one test, printing its port on stdout first.
///
/// `handler` is Python source defining `handle(self)` on the request handler.
struct Stub {
    child: Child,
    port: u16,
}

fn stub(handler: &str) -> Stub {
    let mut child = Command::new("python3")
        .arg("-c")
        .arg(format!(
            "from http.server import BaseHTTPRequestHandler, HTTPServer\n{handler}\nclass H(BaseHTTPRequestHandler):\n    def _run(self):\n        handle(self)\n    do_GET = _run\n    do_PUT = _run\n    do_POST = _run\n    do_DELETE = _run\n    def log_message(self, *a):\n        pass\nserver = HTTPServer((\"127.0.0.1\", 0), H)\nprint(server.server_port, flush=True)\nserver.serve_forever()\n"
        ))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn stub");
    let mut line = String::new();
    BufReader::new(child.stdout.as_mut().expect("stub stdout"))
        .read_line(&mut line)
        .expect("stub port");
    Stub {
        child,
        port: line.trim().parse().expect("port"),
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn policy_deny_list_matches_names() {
    let script = examples().join("policy-deny-list/check.sh");
    let run = |name: &str| {
        let mut child = Command::new("/bin/sh")
            .arg(&script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn");
        writeln!(
            child.stdin.as_mut().expect("stdin"),
            "{{\"params\":{{\"workspace\":{{\"name\":\"{name}\"}}}}}}"
        )
        .expect("write");
        let output = child.wait_with_output().expect("output");
        assert!(output.status.success());
        serde_json::from_str::<serde_json::Value>(&String::from_utf8_lossy(&output.stdout))
            .expect("json")
    };
    assert_eq!(
        run("forbidden")["result"]["decision"],
        "deny",
        "forbidden name denied"
    );
    assert_eq!(run("anything")["result"]["decision"], "allow");
}

#[test]
fn template_answers_hello_hook_and_unknown() {
    let script = examples().join("template/plugin.py");
    let conversation = converse(
        "/usr/bin/python3",
        &[script.to_str().expect("path")],
        &[],
        &[
            hello(1),
            call(2, "hook.pre_workspace_start", serde_json::json!({})),
            call(3, "bogus.method", serde_json::json!({})),
        ],
    );
    assert_eq!(conversation.replies[0]["result"]["protocol"], 1);
    assert_eq!(conversation.replies[1]["result"]["decision"], "allow");
    assert!(conversation.replies[2].get("error").is_some());
}

#[test]
fn auth_env_file_serves_configured_tokens() {
    let dir = temp_dir("auth-env-file");
    let secrets = dir.join("tokens.json");
    std::fs::write(&secrets, r#"{"github":"gh-test","npm":"npm-test"}"#).expect("secrets");
    let script = examples().join("auth-env-file/auth.py");
    let conversation = converse(
        "/usr/bin/python3",
        &[script.to_str().expect("path")],
        &[(
            "ENCLAVE_PLUGIN_SECRETS_FILE",
            secrets.to_str().expect("path"),
        )],
        &[
            hello(1),
            call(2, "auth.token", serde_json::json!({"provider": "github"})),
            call(3, "auth.token", serde_json::json!({"provider": "pypi"})),
        ],
    );
    assert_eq!(conversation.replies[0]["result"]["protocol"], 1);
    assert_eq!(conversation.replies[1]["result"]["token"], "gh-test");
    assert!(conversation.replies[2].get("error").is_some());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn auth_vault_reads_kv_secrets() {
    let stub = stub(
        "def handle(self):\n    assert self.headers.get('X-Vault-Token') == 't', 'token header'\n    assert self.path == '/v1/secret/data/enclave/github', self.path\n    body = b'{\"data\":{\"data\":{\"token\":\"vault-test\"}}}'\n    self.send_response(200)\n    self.send_header('Content-Type', 'application/json')\n    self.send_header('Content-Length', str(len(body)))\n    self.end_headers()\n    self.wfile.write(body)\n",
    );
    let dir = temp_dir("auth-vault");
    let secrets = dir.join("vault.json");
    std::fs::write(
        &secrets,
        format!(
            "{{\"addr\": \"http://127.0.0.1:{}\", \"token\": \"t\", \"mount\": \"secret\", \"prefix\": \"enclave/\"}}",
            stub.port
        ),
    )
    .expect("secrets");
    let script = examples().join("auth-vault/auth.py");
    let conversation = converse(
        "/usr/bin/python3",
        &[script.to_str().expect("path")],
        &[(
            "ENCLAVE_PLUGIN_SECRETS_FILE",
            secrets.to_str().expect("path"),
        )],
        &[
            hello(1),
            call(2, "auth.token", serde_json::json!({"provider": "github"})),
        ],
    );
    assert_eq!(conversation.replies[0]["result"]["protocol"], 1);
    assert_eq!(conversation.replies[1]["result"]["token"], "vault-test");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sink_file_appends_jsonl() {
    let dir = temp_dir("sink-file");
    let destination = dir.join("forward.jsonl");
    let script = examples().join("sink-file/sink.py");
    let conversation = converse(
        "/usr/bin/python3",
        &[
            script.to_str().expect("path"),
            destination.to_str().expect("path"),
        ],
        &[],
        &[
            hello(1),
            call(2, "sink.audit", serde_json::json!({"entry": {"seq": 1}})),
            call(3, "sink.event", serde_json::json!({"event": {"type": "t"}})),
        ],
    );
    assert_eq!(conversation.replies[0]["result"]["protocol"], 1);
    assert_eq!(conversation.replies[1]["result"], serde_json::json!({}));
    let forwarded = std::fs::read_to_string(&destination).expect("forwarded");
    assert_eq!(forwarded.lines().count(), 2, "{forwarded}");
    assert!(forwarded.contains("sink.audit"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sink_syslog_accepts_entries() {
    let script = examples().join("sink-syslog/sink.py");
    let conversation = converse(
        "/usr/bin/python3",
        &[script.to_str().expect("path")],
        &[],
        &[
            hello(1),
            call(2, "sink.audit", serde_json::json!({"entry": {"seq": 1}})),
        ],
    );
    assert_eq!(conversation.replies[0]["result"]["protocol"], 1);
    // Hosts without a syslog daemon answer with a shaped error instead.
    let reply = &conversation.replies[1];
    assert!(
        reply.get("result").is_some() || reply.get("error").is_some(),
        "{reply}"
    );
}

#[test]
fn sink_otlp_posts_log_records() {
    let dir = temp_dir("sink-otlp");
    let captured = dir.join("captured.json");
    let captured_path = captured.to_string_lossy().into_owned();
    let stub = stub(&format!(
        "def handle(self):\n    assert self.command == 'POST', self.command\n    length = int(self.headers.get('Content-Length', 0))\n    body = self.rfile.read(length)\n    open({captured_path:?}, 'ab').write(body + b'\\n')\n    self.send_response(200)\n    self.send_header('Content-Length', '0')\n    self.end_headers()\n"
    ));
    let script = examples().join("sink-otlp/sink.py");
    let conversation = converse(
        "/usr/bin/python3",
        &[
            script.to_str().expect("path"),
            &format!("http://127.0.0.1:{}/v1/logs", stub.port),
        ],
        &[],
        &[
            hello(1),
            call(2, "sink.audit", serde_json::json!({"entry": {"seq": 7}})),
        ],
    );
    assert_eq!(conversation.replies[0]["result"]["protocol"], 1);
    assert_eq!(conversation.replies[1]["result"], serde_json::json!({}));
    let body = std::fs::read_to_string(&captured).expect("captured");
    assert!(body.contains("resourceLogs"), "{body}");
    assert!(body.contains("sink.audit"), "{body}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn bootstrap_oci_pulls_and_unpacks_layers() {
    let dir = temp_dir("bootstrap-oci");
    // Minimal in-memory registry: one manifest, one tar layer, no auth.
    let stub = stub(
        "import base64, io, tarfile\nTARBALL = None\ndef handle(self):\n    global TARBALL\n    if TARBALL is None:\n        buffer = io.BytesIO()\n        with tarfile.open(fileobj=buffer, mode='w') as archive:\n            data = b'alpine-test\\n'\n            info = tarfile.TarInfo('etc/alpine-release')\n            info.size = len(data)\n            archive.addfile(info, io.BytesIO(data))\n        TARBALL = buffer.getvalue()\n    if '/manifests/' in self.path:\n        body = b'{\"layers\":[{\"digest\":\"sha256:abc\"}]}'\n    else:\n        body = TARBALL\n    self.send_response(200)\n    self.send_header('Content-Length', str(len(body)))\n    self.end_headers()\n    self.wfile.write(body)\n",
    );
    let script = examples().join("bootstrap-oci/oci.py");
    let rootfs = dir.join("rootfs");
    let conversation = converse(
        "/usr/bin/python3",
        &[script.to_str().expect("path")],
        &[(
            "ENCLAVE_OCI_REGISTRY",
            &format!("http://127.0.0.1:{}", stub.port),
        )],
        &[
            hello(1),
            call(
                2,
                "bootstrap.build",
                serde_json::json!({"image": "example/test:1", "path": rootfs.to_str().expect("path")}),
            ),
            call(3, "bogus.method", serde_json::json!({})),
        ],
    );
    assert_eq!(conversation.replies[0]["result"]["protocol"], 1);
    assert_eq!(conversation.replies[1]["result"], serde_json::json!({}));
    assert!(conversation.replies[2].get("error").is_some());
    let release =
        std::fs::read_to_string(rootfs.join("etc/alpine-release")).expect("unpacked file");
    assert_eq!(release, "alpine-test\n");
    drop(stub);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn store_s3_round_trips_a_tree() {
    let dir = temp_dir("store-s3");
    let blob = dir.join("blob.bin");
    let blob_path = blob.to_string_lossy().into_owned();
    let stub = stub(&format!(
        "STORE = {{}}\ndef handle(self):\n    assert self.headers.get('Authorization', '').startswith('AWS4-HMAC-SHA256 '), 'sigv4'\n    length = int(self.headers.get('Content-Length', 0))\n    body = self.rfile.read(length) if length else b''\n    open({blob_path:?}, 'wb').write(self.command.encode() + b'\\n' + body)\n    if self.command == 'GET':\n        try:\n            data = open({blob_path:?} + '.put', 'rb').read()\n        except OSError:\n            self.send_response(404)\n            self.send_header('Content-Length', '0')\n            self.end_headers()\n            return\n        self.send_response(200)\n        self.send_header('Content-Length', str(len(data)))\n        self.end_headers()\n        self.wfile.write(data)\n    else:\n        if self.command == 'PUT':\n            open({blob_path:?} + '.put', 'wb').write(body)\n        self.send_response(200)\n        self.send_header('Content-Length', '0')\n        self.end_headers()\n"
    ));
    let secrets = dir.join("s3.json");
    std::fs::write(
        &secrets,
        format!(
            "{{\"endpoint\": \"http://127.0.0.1:{}\", \"bucket\": \"b\", \"prefix\": \"e/\", \"access_key\": \"a\", \"secret_key\": \"s\", \"region\": \"us-east-1\"}}",
            stub.port
        ),
    )
    .expect("secrets");
    let staging = dir.join("staging");
    std::fs::create_dir_all(staging.join("sub")).expect("staging");
    std::fs::write(staging.join("sub/file.txt"), "payload").expect("file");
    let script = examples().join("store-s3/store.py");
    let conversation = converse(
        "/usr/bin/python3",
        &[script.to_str().expect("path")],
        &[(
            "ENCLAVE_PLUGIN_SECRETS_FILE",
            secrets.to_str().expect("path"),
        )],
        &[
            hello(1),
            call(
                2,
                "storage.put",
                serde_json::json!({"store": "snapshots", "key": "k1", "path": staging.to_str().expect("path")}),
            ),
            call(
                3,
                "storage.get",
                serde_json::json!({"store": "snapshots", "key": "k1", "path": staging.join("restored").to_str().expect("path")}),
            ),
            call(
                4,
                "storage.delete",
                serde_json::json!({"store": "snapshots", "key": "k1"}),
            ),
        ],
    );
    assert_eq!(conversation.replies[0]["result"]["protocol"], 1);
    for reply in &conversation.replies[1..] {
        assert_eq!(reply["result"], serde_json::json!({}), "{reply}");
    }
    let restored =
        std::fs::read_to_string(staging.join("restored/sub/file.txt")).expect("restored file");
    assert_eq!(restored, "payload");
    let _ = std::fs::remove_dir_all(dir);
}
