//! MCP adapter smoke: the full tool flow against a live daemon.
//!
//! Spawns the real `enclave-mcp` stdio server pointed at an ephemeral
//! daemon and walks create → write → exec → read → snapshot → restore →
//! destroy over JSON-RPC, asserting every step answers. The server build is
//! refreshed only when its sources are newer than the last build.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use enclave_client::Client;
use serde_json::{json, Value};

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

fn mcp_entry() -> PathBuf {
    let package = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("packages/mcp");
    let entry = package.join("dist/index.js");
    if entry.is_file() && !sources_newer_than(&package.join("src"), &entry) {
        return entry;
    }
    // The SDK is unpublished: mcp's file: dependency needs its dist/
    // built from this checkout first (the sdk CI leg does the same).
    let sdk = package.join("../sdk");
    if !sdk.join("dist/index.js").is_file() {
        if !sdk.join("node_modules").is_dir() {
            let status = Command::new("npm")
                .args(["ci", "--ignore-scripts"])
                .current_dir(&sdk)
                .status()
                .expect("run npm ci for @enclave/sdk");
            assert!(status.success(), "npm ci failed for @enclave/sdk");
        }
        let status = Command::new("npm")
            .args(["run", "build"])
            .current_dir(&sdk)
            .status()
            .expect("build @enclave/sdk");
        assert!(status.success(), "npm run build failed for @enclave/sdk");
    }
    if !package.join("node_modules").is_dir() {
        let status = Command::new("npm")
            .args(["ci", "--ignore-scripts"])
            .current_dir(&package)
            .status()
            .expect("run npm ci for @enclave/mcp");
        assert!(status.success(), "npm ci failed for @enclave/mcp");
    }
    let status = Command::new("npm")
        .args(["run", "build"])
        .current_dir(&package)
        .status()
        .expect("build @enclave/mcp");
    assert!(status.success(), "npm run build failed for @enclave/mcp");
    assert!(entry.is_file(), "mcp entry still missing after build");
    entry
}

fn sources_newer_than(src: &Path, entry: &Path) -> bool {
    let entry_time = std::fs::metadata(entry)
        .and_then(|meta| meta.modified())
        .ok();
    let mut stack = vec![src.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(read) = std::fs::read_dir(&dir) else {
            return true;
        };
        for child in read.flatten() {
            let path = child.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let modified = std::fs::metadata(&path)
                .and_then(|meta| meta.modified())
                .ok();
            if modified > entry_time {
                return true;
            }
        }
    }
    false
}

struct McpPeer {
    child: Child,
    next_id: u64,
    reader: BufReader<std::process::ChildStdout>,
}

impl McpPeer {
    fn spawn(entry: &Path, socket: &Path) -> Self {
        let mut child = Command::new("node")
            .arg(entry)
            .env("ENCLAVE_SOCKET", socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the MCP server");
        let stdout = child.stdout.take().expect("piped MCP stdout");
        Self {
            child,
            next_id: 1,
            reader: BufReader::new(stdout),
        }
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let line = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))
        .expect("serialize JSON-RPC request");
        let stdin = self.child.stdin.as_mut().expect("piped MCP stdin");
        writeln!(stdin, "{line}").expect("write MCP request");
        stdin.flush().expect("flush MCP request");
        let mut response = String::new();
        self.reader
            .read_line(&mut response)
            .expect("read MCP response");
        assert!(!response.is_empty(), "MCP server closed stdout");
        let parsed: Value = serde_json::from_str(&response).expect("parse MCP response");
        assert_eq!(parsed["id"], id, "MCP response id mismatch");
        if parsed.get("error").is_some() {
            panic!("MCP request {method} failed: {}", parsed["error"]);
        }
        parsed["result"].clone()
    }

    fn notify(&mut self, method: &str) {
        let line = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "method": method,
        }))
        .expect("serialize JSON-RPC notification");
        let stdin = self.child.stdin.as_mut().expect("piped MCP stdin");
        writeln!(stdin, "{line}").expect("write MCP notification");
        stdin.flush().expect("flush MCP notification");
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> String {
        let result = self.request(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        );
        assert_eq!(
            result["isError"], false,
            "MCP tool {name} reported an error: {result}"
        );
        result["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("MCP tool {name} returned no text: {result}"))
            .to_string()
    }
}

impl Drop for McpPeer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn mcp_tool_flow_against_a_live_daemon() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-mcp");
    let socket_dir = state_dir("enclave-int-mcp-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    client
        .put(
            "/v1/sandboxes/mcpsmoke",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");

    let mut mcp = McpPeer::spawn(&mcp_entry(), &socket);
    let hello = mcp.request("initialize", json!({}));
    assert_eq!(hello["serverInfo"]["name"], "enclave");
    mcp.notify("notifications/initialized");
    let tools = mcp.request("tools/list", json!({}));
    let names: Vec<&str> = tools["tools"]
        .as_array()
        .expect("tool list")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    for expected in [
        "workspace_create",
        "exec",
        "read_file",
        "write_file",
        "snapshot",
        "restore",
        "workspace_destroy",
    ] {
        assert!(names.contains(&expected), "missing MCP tool {expected}");
    }

    let base = json!({ "sandbox": "mcpsmoke", "workspace": "agent" });
    let created = mcp.call_tool(
        "workspace_create",
        json!({ "sandbox": "mcpsmoke", "workspace": "agent" }),
    );
    assert!(
        created.contains("agent"),
        "unexpected create text: {created}"
    );

    let mut write = base.clone();
    write["path"] = json!("/home/smoke.txt");
    write["content"] = json!("smoke-ok");
    assert_eq!(mcp.call_tool("write_file", write).as_str(), "written");

    let ran = mcp.call_tool(
        "exec",
        json!({
            "sandbox": "mcpsmoke",
            "workspace": "agent",
            "argv": ["cat", "/home/smoke.txt"],
        }),
    );
    assert!(ran.contains("exit_code=0"), "unexpected exec text: {ran}");
    assert!(ran.contains("smoke-ok"), "exec missed the file: {ran}");

    let mut read = base.clone();
    read["path"] = json!("/home/smoke.txt");
    assert_eq!(
        mcp.call_tool("read_file", read.clone()).as_str(),
        "smoke-ok"
    );

    let mut snap = base.clone();
    snap["name"] = json!("pre");
    let snap_result: Value =
        serde_json::from_str(&mcp.call_tool("snapshot", snap)).expect("snapshot JSON");

    let mut rewrite = base.clone();
    rewrite["path"] = json!("/home/smoke.txt");
    rewrite["content"] = json!("changed");
    assert_eq!(mcp.call_tool("write_file", rewrite).as_str(), "written");
    assert_eq!(mcp.call_tool("read_file", read.clone()).as_str(), "changed");

    let snapshot_name = snap_result["name"]
        .as_str()
        .or(snap_result["snapshot"].as_str())
        .unwrap_or("pre");
    let mut restore = base.clone();
    restore["snapshot"] = json!(snapshot_name);
    mcp.call_tool("restore", restore);
    assert_eq!(
        mcp.call_tool("read_file", read.clone()).as_str(),
        "smoke-ok",
        "restore did not roll the file back"
    );

    mcp.call_tool("workspace_destroy", base.clone());
    let workspaces = client
        .get("/v1/sandboxes/mcpsmoke/workspaces")
        .expect("list workspaces");
    let names: Vec<&str> = workspaces["data"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item["name"].as_str().or(item["workspace"].as_str()))
                .collect()
        })
        .unwrap_or_default();
    assert!(
        !names.contains(&"agent"),
        "workspace still listed after MCP destroy: {workspaces}"
    );

    drop(mcp);
    client
        .delete("/v1/sandboxes/mcpsmoke")
        .expect("destroy sandbox");
    drop(daemon);
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
