//! Nearest `enclave.toml` discovery for zero-config connections.
//!
//! Only the `[connection]` (`socket`, `mode`) and `[project]` (`name`, `id`)
//! string values are read; everything else is ignored, so this is a small
//! subset parser rather than full TOML. It mirrors the TypeScript and Python
//! SDK readers key for key.

use std::path::{Path, PathBuf};

/// The connection fields an SDK reads from `enclave.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectionFile {
    /// `[connection] socket`.
    pub socket: Option<String>,
    /// `[connection] mode`: `system`, `user`, or `ssh://...`.
    pub mode: Option<String>,
    /// `[project] name` (or `id`).
    pub project: Option<String>,
}

/// Find and read the nearest `enclave.toml`, walking up from the current
/// directory. Returns `None` when no file is found. Errors when `[project] id`
/// and `name` disagree, matching the CLI.
pub fn read_connection_file() -> Result<Option<ConnectionFile>, String> {
    let start = std::env::current_dir()
        .map_err(|error| format!("cannot read the working directory: {error}"))?;
    read_connection_file_from(&start)
}

/// Find and read the nearest `enclave.toml` walking up from `start`.
pub fn read_connection_file_from(start: &Path) -> Result<Option<ConnectionFile>, String> {
    let mut directory = start;
    loop {
        let candidate = directory.join("enclave.toml");
        if candidate.is_file() {
            let text = std::fs::read_to_string(&candidate)
                .map_err(|error| format!("cannot read {}: {error}", candidate.display()))?;
            return parse_connection_file(&text).map(Some);
        }
        match directory.parent() {
            Some(parent) => directory = parent,
            None => return Ok(None),
        }
    }
}

/// Parse the connection subset of an `enclave.toml` document.
pub fn parse_connection_file(text: &str) -> Result<ConnectionFile, String> {
    let mut socket = None;
    let mut mode = None;
    let mut project_name = None;
    let mut project_id = None;
    let mut section = "";
    for raw_line in text.lines() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            section = name.trim();
            continue;
        }
        let Some((key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            || key.is_empty()
        {
            continue;
        }
        let Some(value) = parse_string(raw_value.trim()) else {
            continue;
        };
        match (section, key) {
            ("connection", "socket") => socket = Some(value),
            ("connection", "mode") => mode = Some(value),
            ("project", "name") => project_name = Some(value),
            ("project", "id") => project_id = Some(value),
            _ => {}
        }
    }
    if let (Some(id), Some(name)) = (project_id.as_deref(), project_name.as_deref()) {
        if id != name {
            return Err(format!(
                "project.id '{id}' and project.name '{name}' disagree; keep one"
            ));
        }
    }
    Ok(ConnectionFile {
        socket,
        mode,
        project: project_id.or(project_name),
    })
}

/// Cut a `#` comment starting outside a double-quoted string.
fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_string = false;
    let mut escaped = false;
    for (index, byte) in bytes.iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == b'"' {
                in_string = false;
            }
            continue;
        }
        if *byte == b'"' {
            in_string = true;
        } else if *byte == b'#' {
            return &line[..index];
        }
    }
    line
}

/// Parse a double-quoted or literal TOML string; `None` for anything else.
fn parse_string(raw: &str) -> Option<String> {
    if let Some(body) = raw
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        let mut out = String::with_capacity(body.len());
        let mut chars = body.chars();
        while let Some(char) = chars.next() {
            if char == '\\' {
                match chars.next()? {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    other => out.push(other),
                }
            } else {
                out.push(char);
            }
        }
        return Some(out);
    }
    if let Some(body) = raw
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
    {
        return Some(body.to_string());
    }
    None
}

/// Resolve the default socket path: `ENCLAVE_SOCKET`, then the connection
/// file (honouring `connection.mode` like the CLI), then the built-in default.
pub fn default_socket_path() -> Result<PathBuf, String> {
    let env = std::env::var("ENCLAVE_SOCKET")
        .ok()
        .filter(|value| !value.is_empty());
    let file = read_connection_file()?;
    let runtime_dir = std::env::var("XDG_RUNTIME_DIR").ok();
    resolve_socket_path(env.as_deref(), file.as_ref(), runtime_dir.as_deref()).map(PathBuf::from)
}

/// Pure precedence: explicit env, then the connection file, then the default.
fn resolve_socket_path(
    env_socket: Option<&str>,
    file: Option<&ConnectionFile>,
    runtime_dir: Option<&str>,
) -> Result<String, String> {
    if let Some(socket) = env_socket {
        return Ok(socket.to_string());
    }
    if let Some(socket) = connection_file_socket(file, runtime_dir)? {
        return Ok(socket);
    }
    // Mirror the CLI's built-in default runtime dir: root uses
    // /run/enclave; non-root uses XDG_RUNTIME_DIR or /run/user/<uid>.
    let uid = unsafe { libc::geteuid() };
    if uid == 0 {
        return Ok("/run/enclave/manager.sock".to_string());
    }
    if let Some(runtime) = runtime_dir.filter(|dir| !dir.is_empty()) {
        return Ok(format!("{runtime}/enclave/manager.sock"));
    }
    Ok(format!("/run/user/{uid}/enclave/manager.sock"))
}

/// The `enclave.toml` socket, honouring `connection.mode` like the CLI.
fn connection_file_socket(
    file: Option<&ConnectionFile>,
    runtime_dir: Option<&str>,
) -> Result<Option<String>, String> {
    let Some(file) = file else {
        return Ok(None);
    };
    let mode = file.mode.as_deref().map(str::trim).unwrap_or_default();
    if mode.is_empty() || mode == "system" {
        return Ok(file.socket.clone());
    }
    if mode == "user" {
        if let Some(socket) = file.socket.clone() {
            return Ok(Some(socket));
        }
        if let Some(runtime) = runtime_dir.filter(|dir| !dir.is_empty()) {
            return Ok(Some(format!("{runtime}/enclave/manager.sock")));
        }
        // Mirror the CLI: without XDG_RUNTIME_DIR the user socket lives
        // under /run/user/<uid>, not the root daemon's /run/enclave.
        let uid = unsafe { libc::geteuid() };
        return Ok(Some(format!("/run/user/{uid}/enclave/manager.sock")));
    }
    if mode == "ephemeral" {
        return Err(
            "connection.mode 'ephemeral' is a daemon mode, not a connection: \
             start one and pass its socket path"
                .to_string(),
        );
    }
    if mode == "remote" {
        return Err("connection.mode 'remote' needs TLS options: use with_tls instead".to_string());
    }
    if mode.starts_with("ssh://") {
        return Err(
            "connection.mode is an SSH tunnel, which connect() cannot dial: \
             open the tunnel and pass its socket path"
                .to_string(),
        );
    }
    Err(format!(
        "connection.mode must be one of system, user, ephemeral, remote, or ssh://destination, got '{mode}'"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_connection_subset() {
        let file = parse_connection_file(
            "# a comment\n\
             [connection]\n\
             socket = \"/tmp/custom/manager.sock\" # trailing\n\
             mode = \"system\"\n\
             \n\
             [project]\n\
             name = \"acme\"\n\
             \n\
             [defaults]\n\
             sandbox = \"demo\"\n\
             ignored = 42\n",
        )
        .expect("parse");
        assert_eq!(file.socket.as_deref(), Some("/tmp/custom/manager.sock"));
        assert_eq!(file.mode.as_deref(), Some("system"));
        assert_eq!(file.project.as_deref(), Some("acme"));
    }

    #[test]
    fn disagreeing_id_and_name_fail() {
        let error = parse_connection_file("[project]\nname = \"a\"\nid = \"b\"\n")
            .expect_err("must disagree");
        assert!(error.contains("disagree"), "{error}");
    }

    #[test]
    fn nearest_file_wins_walking_up() {
        let root = std::env::temp_dir().join(format!("enclave-conn-test-{}", uuid::Uuid::new_v4()));
        let nested = root.join("a").join("b");
        std::fs::create_dir_all(&nested).expect("dirs");
        std::fs::write(root.join("enclave.toml"), "[project]\nname = \"outer\"\n").expect("outer");
        std::fs::write(
            root.join("a").join("enclave.toml"),
            "[connection]\nsocket = \"/tmp/inner.sock\"\n",
        )
        .expect("inner");
        let found = read_connection_file_from(&nested).expect("read");
        assert_eq!(
            found,
            Some(ConnectionFile {
                socket: Some("/tmp/inner.sock".to_string()),
                mode: None,
                project: None,
            })
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn precedence_is_env_then_file_then_default() {
        let file = ConnectionFile {
            socket: Some("/tmp/file.sock".to_string()),
            mode: None,
            project: Some("acme".to_string()),
        };
        assert_eq!(
            resolve_socket_path(Some("/tmp/env.sock"), Some(&file), None).unwrap(),
            "/tmp/env.sock"
        );
        assert_eq!(
            resolve_socket_path(None, Some(&file), None).unwrap(),
            "/tmp/file.sock"
        );
        // Built-in default mirrors the CLI runtime dir for this uid.
        let uid = unsafe { libc::geteuid() };
        let expected = if uid == 0 {
            "/run/enclave/manager.sock".to_string()
        } else {
            format!("/run/user/{uid}/enclave/manager.sock")
        };
        assert_eq!(resolve_socket_path(None, None, None).unwrap(), expected);
    }

    #[test]
    fn user_mode_resolves_the_user_socket() {
        let file = ConnectionFile {
            socket: None,
            mode: Some("user".to_string()),
            project: None,
        };
        assert_eq!(
            resolve_socket_path(None, Some(&file), Some("/run/user/1000")).unwrap(),
            "/run/user/1000/enclave/manager.sock"
        );
        assert!(resolve_socket_path(
            None,
            Some(&ConnectionFile {
                socket: None,
                mode: Some("ssh://h:22/x.sock".to_string()),
                project: None,
            }),
            None
        )
        .is_err());
    }
}
