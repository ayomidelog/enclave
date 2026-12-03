use std::path::{Component, Path};

pub(crate) fn sanitize_workspace_cwd(cwd: impl AsRef<str>) -> String {
    let cwd = cwd.as_ref();
    if cwd.is_empty() || cwd.chars().any(char::is_control) {
        return "/home".to_string();
    }

    let mut normalized_parts = Vec::new();
    for component in Path::new(cwd).components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => return "/home".to_string(),
            Component::Normal(part) => normalized_parts.push(part.to_string_lossy().to_string()),
            Component::Prefix(_) => return "/home".to_string(),
        }
    }

    if normalized_parts.first().map(|part| part.as_str()) != Some("home") {
        return "/home".to_string();
    }

    if normalized_parts.len() == 1 {
        "/home".to_string()
    } else {
        format!("/{}", normalized_parts.join("/"))
    }
}

/// The working directory a strict exec runs in, when the request names it exactly.
///
/// Strict rejects what sanitize would silently rewrite: a path outside the
/// `/home` view, an escape through `..`, or anything that normalizes to a
/// different string. A trailing slash is the one tolerated difference.
pub(crate) fn strict_cwd_effective(cwd: &str) -> Option<String> {
    if cwd != "/home" && !cwd.starts_with("/home/") {
        return None;
    }
    let effective = sanitize_workspace_cwd(cwd);
    let requested = cwd.trim_end_matches('/');
    let requested = if requested.is_empty() { "/" } else { requested };
    if effective != requested {
        return None;
    }
    Some(effective)
}

/// Whether a directory exists inside a running workspace's filesystem view.
pub(crate) fn cwd_reachable_in_runtime(pid: u32, effective: &str) -> bool {
    Path::new("/proc")
        .join(pid.to_string())
        .join("root")
        .join(effective.trim_start_matches('/'))
        .is_dir()
}

#[cfg(test)]
#[path = "../../tests/src/workspace/cwd.rs"]
mod tests;
