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
    #[serde(default = "default_project")]
    pub project: String,
    pub action: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    pub result: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditVerify {
    pub ok: bool,
    pub entries: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

struct State {
    seq: u64,
    last_hash: String,
}

pub struct AuditLog {
    path: PathBuf,
    state: Mutex<State>,
}

impl AuditLog {
    pub fn open(state_dir: &Path) -> Result<Self> {
        let path = state_dir.join("audit.log");
        let (seq, last_hash) = match last_entry(&path)? {
            Some(entry) => (entry.seq, entry.hash),
            None => (0, "0".repeat(64)),
        };
        Ok(Self {
            path,
            state: Mutex::new(State { seq, last_hash }),
        })
    }

    pub fn entries(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .seq
    }

    pub fn append(
        &self,
        actor_uid: u32,
        action: &str,
        target: &str,
        operation_id: Option<&str>,
        result: &str,
        error_code: Option<&str>,
    ) -> Result<()> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let seq = state.seq + 1;
        let mut entry = AuditEntry {
            seq,
            ts: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            actor_uid,
            project: crate::project::current(),
            action: action.to_string(),
            target: target.to_string(),
            operation_id: operation_id.map(str::to_string),
            result: result.to_string(),
            error_code: error_code.map(str::to_string),
            prev_hash: state.last_hash.clone(),
            hash: String::new(),
        };
        entry.hash = hash_entry(&entry)?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)
            .with_context(|| format!("failed to open audit log {}", self.path.display()))?;
        serde_json::to_writer(&mut file, &entry)?;
        file.write_all(b"\n")?;
        file.sync_data()?;
        state.seq = seq;
        state.last_hash = entry.hash;
        Ok(())
    }
}

pub fn list(
    state_dir: &Path,
    since: Option<u64>,
    action: Option<&str>,
    project: &str,
) -> Result<Vec<AuditEntry>> {
    let path = state_dir.join("audit.log");
    let entries = match fs::File::open(&path) {
        Ok(file) => read_entries(BufReader::new(file))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error).context("failed to read audit log"),
    };
    Ok(entries
        .into_iter()
        .filter(|entry| entry.project == project)
        .filter(|entry| since.is_none_or(|since| entry.seq > since))
        .filter(|entry| action.is_none_or(|action| entry.action == action))
        .collect())
}

pub fn verify(state_dir: &Path) -> Result<AuditVerify> {
    let path = state_dir.join("audit.log");
    let entries = match fs::File::open(&path) {
        Ok(file) => read_entries(BufReader::new(file))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(AuditVerify {
                ok: true,
                entries: 0,
                error: None,
            })
        }
        Err(error) => return Err(error).context("failed to read audit log"),
    };
    let mut previous = "0".repeat(64);
    for entry in &entries {
        if entry.prev_hash != previous {
            return Ok(AuditVerify {
                ok: false,
                entries: entries.len(),
                error: Some(format!("entry {} has a broken previous hash", entry.seq)),
            });
        }
        if hash_entry(entry)? != entry.hash {
            return Ok(AuditVerify {
                ok: false,
                entries: entries.len(),
                error: Some(format!("entry {} does not match its hash", entry.seq)),
            });
        }
        previous = entry.hash.clone();
    }
    Ok(AuditVerify {
        ok: true,
        entries: entries.len(),
        error: None,
    })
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
        action: &'a str,
        target: &'a str,
        operation_id: Option<&'a str>,
        result: &'a str,
        error_code: Option<&'a str>,
        prev_hash: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        project: Option<&'a str>,
    }
    let payload = Payload {
        seq: entry.seq,
        ts: &entry.ts,
        actor_uid: entry.actor_uid,
        action: &entry.action,
        target: &entry.target,
        operation_id: entry.operation_id.as_deref(),
        result: &entry.result,
        error_code: entry.error_code.as_deref(),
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
