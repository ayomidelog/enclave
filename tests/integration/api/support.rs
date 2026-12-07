use super::*;

pub(crate) fn boot(name: &str) -> (PathBuf, PathBuf, TestDaemon, Client) {
    let state = state_dir(name);
    let socket_dir = state_dir(&format!("{name}-socket"));
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    (state, socket_dir, daemon, client)
}

pub(crate) fn ensure_app(client: &Client) {
    client
        .put(
            "/v1/sandboxes/api-test",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/api-test/workspaces/app",
            Some(&json!({
                "limits": { "memory_mb": 256, "max_procs": 64 }
            })),
        )
        .expect("ensure workspace");
}

pub(crate) fn write_api_file(client: &Client) {
    client
        .write_file("api-test", "app", "/home/api.txt", b"hello file api", true)
        .expect("write file");
}

pub(crate) fn sandbox_id(client: &Client) -> String {
    client.get("/v1/sandboxes/api-test").expect("sandbox id")["id"]
        .as_str()
        .expect("sandbox id string")
        .to_string()
}

pub(crate) fn read_event(stream: &mut UnixStream, text: &mut String, event: &str) {
    let mut buffer = [0_u8; 4096];
    while !text.contains(event) {
        let read = stream.read(&mut buffer).expect("read event stream");
        if read == 0 {
            break;
        }
        text.push_str(&String::from_utf8_lossy(&buffer[..read]));
    }
    assert!(
        text.contains(event),
        "event {event} was not delivered: {text}"
    );
}
