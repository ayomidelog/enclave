use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub ts: String,
    pub actor_uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_gid: Option<u32>,
    #[serde(default = "default_project")]
    pub project: String,
    pub action: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<u64>,
    pub result: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Default)]
pub struct NewEntry<'a> {
    pub actor_uid: u32,
    pub actor_gid: Option<u32>,
    pub client: Option<&'a str>,
    pub connection: Option<u64>,
    pub action: &'a str,
    pub target: &'a str,
    pub operation_id: Option<&'a str>,
    pub result: &'a str,
    pub error_code: Option<&'a str>,
    pub details: Option<serde_json::Value>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditVerify {
    pub ok: bool,
    pub entries: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub const DEFAULT_ROTATE_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_RETAIN_FILES: usize = 10;

#[derive(Debug, Clone, Copy)]
pub struct Rotation {
    pub max_bytes: u64,
    pub retain_files: usize,
}

impl Default for Rotation {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_ROTATE_BYTES,
            retain_files: DEFAULT_RETAIN_FILES,
        }
    }
}

struct ChainState {
    seq: u64,
    last_hash: String,
}

impl Default for ChainState {
    fn default() -> Self {
        Self {
            seq: 0,
            last_hash: "0".repeat(64),
        }
    }
}

pub struct AuditLog {
    state_dir: PathBuf,
    chains: Mutex<BTreeMap<String, ChainState>>,
    rotation: Rotation,
}

impl AuditLog {
    pub fn open(state_dir: &Path) -> Result<Self> {
        Self::open_with(state_dir, Rotation::default())
    }

    pub fn open_with(state_dir: &Path, rotation: Rotation) -> Result<Self> {
        migrate_legacy_chains(state_dir)?;
        let mut chains = BTreeMap::new();
        if let Some(entry) = chain_tip(state_dir, crate::project::DEFAULT_PROJECT)? {
            chains.insert(
                crate::project::DEFAULT_PROJECT.to_string(),
                ChainState {
                    seq: entry.seq,
                    last_hash: entry.hash,
                },
            );
        }
        for (project, _) in crate::project::project_dirs(state_dir)? {
            if let Some(entry) = chain_tip(state_dir, &project)? {
                chains.insert(
                    project,
                    ChainState {
                        seq: entry.seq,
                        last_hash: entry.hash,
                    },
                );
            }
        }
        Ok(Self {
            state_dir: state_dir.to_path_buf(),
            chains: Mutex::new(chains),
            rotation,
        })
    }

    pub fn entries(&self) -> u64 {
        self.chains
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .values()
            .map(|state| state.seq)
            .sum()
    }

    pub fn list(
        &self,
        since: Option<u64>,
        action: Option<&str>,
        actor: Option<u32>,
        operation_id: Option<&str>,
        project: &str,
    ) -> Result<Vec<AuditEntry>> {
        let _guard = self
            .chains
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        Ok(read_chain(&self.state_dir, project)?
            .into_iter()
            .filter(|entry| entry.project == project)
            .filter(|entry| since.is_none_or(|since| entry.seq > since))
            .filter(|entry| action.is_none_or(|action| entry.action == action))
            .filter(|entry| actor.is_none_or(|actor| entry.actor_uid == actor))
            .filter(|entry| operation_id.is_none_or(|id| entry.operation_id.as_deref() == Some(id)))
            .collect())
    }

    pub fn verify(&self, project: &str) -> Result<AuditVerify> {
        let _guard = self
            .chains
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let entries = read_chain(&self.state_dir, project)?;
        let mut previous: Option<String> = None;
        for entry in &entries {
            if let Some(previous) = &previous {
                if entry.prev_hash != *previous {
                    return Ok(AuditVerify {
                        ok: false,
                        entries: entries.len(),
                        error: Some(format!("entry {} has a broken previous hash", entry.seq)),
                    });
                }
            }
            if hash_entry(entry)? != entry.hash {
                return Ok(AuditVerify {
                    ok: false,
                    entries: entries.len(),
                    error: Some(format!("entry {} does not match its hash", entry.seq)),
                });
            }
            previous = Some(entry.hash.clone());
        }
        Ok(AuditVerify {
            ok: true,
            entries: entries.len(),
            error: None,
        })
    }

    pub fn append(&self, entry: NewEntry<'_>) -> Result<()> {
        let project = crate::project::current();
        let path = path_for(&self.state_dir, &project);
        if project != crate::project::DEFAULT_PROJECT {
            crate::project::validate_shared_project_name(&project)?;
            let directory = path.parent().expect("audit file has a parent");
            fs::create_dir_all(directory)
                .with_context(|| format!("failed to create {}", directory.display()))?;
        }
        let mut chains = self
            .chains
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let state = chains.entry(project.clone()).or_default();
        let seq = state.seq + 1;
        let mut entry = AuditEntry {
            seq,
            ts: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            actor_uid: entry.actor_uid,
            actor_gid: entry.actor_gid,
            project,
            action: entry.action.to_string(),
            target: entry.target.to_string(),
            operation_id: entry.operation_id.map(str::to_string),
            client: entry.client.map(str::to_string),
            connection: entry.connection,
            result: entry.result.to_string(),
            error_code: entry.error_code.map(str::to_string),
            details: entry.details,
            prev_hash: state.last_hash.clone(),
            hash: String::new(),
        };
        entry.hash = hash_entry(&entry)?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("failed to open audit log {}", path.display()))?;
        serde_json::to_writer(&mut file, &entry)?;
        file.write_all(b"\n")?;
        file.sync_data()?;
        let len = file.metadata()?.len();
        drop(file);
        state.seq = seq;
        state.last_hash = entry.hash.clone();
        let link = if len > self.rotation.max_bytes {
            Some(rotate(&path, state, &entry, self.rotation.retain_files)?)
        } else {
            None
        };
        drop(chains);
        crate::plugin::sink::audit(&entry);
        if let Some(link) = &link {
            crate::plugin::sink::audit(link);
        }
        Ok(())
    }
}

fn path_for(state_dir: &Path, project: &str) -> PathBuf {
    crate::project::audit_file(state_dir, project)
}

/// Rotated segments of a chain, oldest first. A segment is named
/// `audit-<end seq, zero padded>.log` so lexicographic order is chain order.
fn rotated_files(active: &Path) -> Result<Vec<PathBuf>> {
    let Some(dir) = active.parent() else {
        return Ok(Vec::new());
    };
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("failed to read audit directory"),
    };
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let is_segment = name.starts_with("audit-")
            && name.ends_with(".log")
            && name.len() == "audit-".len() + 20 + ".log".len()
            && name["audit-".len()..name.len() - ".log".len()]
                .chars()
                .all(|char| char.is_ascii_digit());
        if is_segment && entry.file_type().is_ok_and(|kind| kind.is_file()) {
            files.push(entry.path());
        }
    }
    files.sort();
    Ok(files)
}

/// The newest entry of a chain, from the active file or, when it is empty,
/// from the newest retained segment.
fn chain_tip(state_dir: &Path, project: &str) -> Result<Option<AuditEntry>> {
    let active = path_for(state_dir, project);
    if let Some(entry) = last_entry(&active)? {
        return Ok(Some(entry));
    }
    for segment in rotated_files(&active)?.iter().rev() {
        if let Some(entry) = last_entry(segment)? {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

fn write_entry(path: &Path, entry: &AuditEntry, append: bool) -> Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(append)
        .write(!append)
        .truncate(!append)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("failed to open audit log {}", path.display()))?;
    serde_json::to_writer(&mut file, entry)?;
    file.write_all(b"\n")?;
    file.sync_data()?;
    Ok(())
}

/// Move the active file aside and start a new one with a chain-link entry
/// whose previous hash is the old tip, so verification walks one chain.
/// Afterwards delete the oldest segments beyond the retention count.
fn rotate(
    active: &Path,
    state: &mut ChainState,
    trigger: &AuditEntry,
    retain: usize,
) -> Result<AuditEntry> {
    let segment = active.with_file_name(format!("audit-{:020}.log", state.seq));
    fs::rename(active, &segment).with_context(|| {
        format!(
            "failed to rotate {} to {}",
            active.display(),
            segment.display()
        )
    })?;
    let mut link = AuditEntry {
        seq: state.seq + 1,
        ts: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        actor_uid: trigger.actor_uid,
        actor_gid: trigger.actor_gid,
        project: trigger.project.clone(),
        action: "audit.rotate".to_string(),
        target: segment
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("audit.log")
            .to_string(),
        operation_id: None,
        client: trigger.client.clone(),
        connection: trigger.connection,
        result: "succeeded".to_string(),
        error_code: None,
        details: None,
        prev_hash: state.last_hash.clone(),
        hash: String::new(),
    };
    link.hash = hash_entry(&link)?;
    write_entry(active, &link, false)?;
    state.seq = link.seq;
    state.last_hash = link.hash.clone();
    let segments = rotated_files(active)?;
    if segments.len() > retain {
        for stale in &segments[..segments.len() - retain] {
            if let Err(error) = fs::remove_file(stale) {
                tracing::warn!(
                    "failed to delete retained audit segment {}: {error:#}",
                    stale.display()
                );
            }
        }
    }
    Ok(link)
}

fn migrate_legacy_chains(state_dir: &Path) -> Result<()> {
    let legacy = state_dir.join("project-audit");
    let Ok(entries) = fs::read_dir(&legacy) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
            continue;
        }
        let Some(project) = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".log"))
        else {
            continue;
        };
        if crate::project::validate_shared_project_name(project).is_err() {
            continue;
        }
        let target = path_for(state_dir, project);
        if target.exists() {
            continue;
        }
        let parent = target.parent().expect("audit file has a parent");
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
        fs::rename(&path, &target).with_context(|| {
            format!(
                "failed to move legacy audit chain {} to {}",
                path.display(),
                target.display()
            )
        })?;
    }
    Ok(())
}

/// Every retained entry of a chain, oldest first, across rotated segments
/// and the active file. A segment that retention deletes mid-read is
/// skipped: the remaining entries still verify against each other.
fn read_chain(state_dir: &Path, project: &str) -> Result<Vec<AuditEntry>> {
    let active = path_for(state_dir, project);
    let mut files = rotated_files(&active)?;
    files.push(active);
    let mut entries = Vec::new();
    for file in files {
        match fs::File::open(&file) {
            Ok(handle) => entries.extend(read_entries(BufReader::new(handle))?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("failed to read audit log"),
        }
    }
    Ok(entries)
}

fn last_entry(path: &Path) -> Result<Option<AuditEntry>> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("failed to read audit log"),
    };
    let mut last = None;
    for line in BufReader::new(file).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) {
            last = Some(entry);
        }
    }
    Ok(last)
}

fn read_entries(reader: impl BufRead) -> Result<Vec<AuditEntry>> {
    let mut entries = Vec::new();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        entries.push(
            serde_json::from_str(&line).with_context(|| "invalid audit log entry".to_string())?,
        );
    }
    Ok(entries)
}

fn hash_entry(entry: &AuditEntry) -> Result<String> {
    #[derive(Serialize)]
    struct Payload<'a> {
        seq: u64,
        ts: &'a str,
        actor_uid: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        actor_gid: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        client: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        connection: Option<u64>,
        action: &'a str,
        target: &'a str,
        operation_id: Option<&'a str>,
        result: &'a str,
        error_code: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        details: Option<&'a serde_json::Value>,
        prev_hash: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        project: Option<&'a str>,
    }
    let payload = Payload {
        seq: entry.seq,
        ts: &entry.ts,
        actor_uid: entry.actor_uid,
        actor_gid: entry.actor_gid,
        client: entry.client.as_deref(),
        connection: entry.connection,
        action: &entry.action,
        target: &entry.target,
        operation_id: entry.operation_id.as_deref(),
        result: &entry.result,
        error_code: entry.error_code.as_deref(),
        details: entry.details.as_ref(),
        prev_hash: &entry.prev_hash,
        project: (entry.project != crate::project::DEFAULT_PROJECT)
            .then_some(entry.project.as_str()),
    };
    let encoded = serde_json::to_vec(&payload)?;
    let mut digest = Sha256::new();
    digest.update(encoded);
    Ok(format!("{:x}", digest.finalize()))
}

#[cfg(test)]
#[path = "../../tests/src/audit.rs"]
mod tests;

fn default_project() -> String {
    crate::project::DEFAULT_PROJECT.to_string()
}
