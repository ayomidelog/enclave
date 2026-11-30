use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use chrono::{SecondsFormat, Utc};

use super::manifest::validate_name;

const MAX_LOG_BYTES: u64 = 1024 * 1024;
const MAX_LINE_BYTES: usize = 4096;
static LOG_LOCK: Mutex<()> = Mutex::new(());

pub(super) fn append(state_dir: &Path, name: &str, message: &str) -> Result<()> {
    validate_name(name)?;
    let _guard = LOG_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let root = state_dir.join("plugin-logs");
    fs::create_dir_all(&root).with_context(|| format!("failed to create {}", root.display()))?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to secure {}", root.display()))?;
    let path = log_path(state_dir, name);
    rotate_if_needed(&path)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    let timestamp = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    for line in message.lines().filter(|line| !line.is_empty()) {
        let line = truncate(line);
        writeln!(file, "{timestamp} {line}")?;
    }
    file.flush()?;
    Ok(())
}

pub(super) fn tail(state_dir: &Path, name: &str, limit: usize) -> Result<Vec<String>> {
    validate_name(name)?;
    let limit = limit.clamp(1, 5000);
    let _guard = LOG_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let mut lines = Vec::new();
    for path in [
        log_path(state_dir, name).with_extension("log.1"),
        log_path(state_dir, name),
    ] {
        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("failed to read {}", path.display()))
            }
        };
        lines.extend(raw.lines().map(str::to_string));
    }
    if lines.len() > limit {
        lines.drain(..lines.len() - limit);
    }
    Ok(lines)
}

fn log_path(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join("plugin-logs").join(format!("{name}.log"))
}

fn rotate_if_needed(path: &Path) -> Result<()> {
    let size = match fs::metadata(path) {
        Ok(metadata) => metadata.len(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()))
        }
    };
    if size < MAX_LOG_BYTES {
        return Ok(());
    }
    let rotated = path.with_extension("log.1");
    let _ = fs::remove_file(&rotated);
    fs::rename(path, &rotated).with_context(|| format!("failed to rotate {}", path.display()))
}

fn truncate(line: &str) -> &str {
    if line.len() <= MAX_LINE_BYTES {
        return line;
    }
    let mut end = MAX_LINE_BYTES;
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    &line[..end]
}
