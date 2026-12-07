use super::*;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;

fn server(body: String) -> (PathBuf, std::thread::JoinHandle<()>) {
    let dir = std::env::temp_dir().join(format!("enclave-api-{}", unique()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join("manager.sock");
    let listener = UnixListener::bind(&path).expect("bind socket");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buffer).expect("read");
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(response.as_bytes()).expect("write");
    });
    (path, handle)
}

fn unique() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    )
}

#[test]
fn parses_success_envelopes() {
    let (path, server) = server(
        r#"{"schema_version":1,"ok":true,"operation_id":"op-1","data":{"name":"demo"}}"#.into(),
    );
    let value = Client::new(&path).get("/v1/sandboxes/demo").expect("get");
    assert_eq!(value["name"], "demo");
    server.join().expect("server");
    let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
}

#[test]
fn typed_api_errors_preserve_the_code() {
    let (path, server) = server(
        r#"{"schema_version":1,"ok":false,"operation_id":"op-2","error":{"code":"WORKSPACE_STOPPED","message":"stopped","retryable":false}}"#.into(),
    );
    let error = Client::new(&path)
        .get("/v1/sandboxes/demo/workspaces/app")
        .expect_err("api error");
    assert_eq!(
        error.code(),
        Some(enclave_protocol::ErrorCode::WorkspaceStopped)
    );
    server.join().expect("server");
    let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
}
