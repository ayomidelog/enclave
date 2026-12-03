//! The recorded resolution of a template's inheritance chain.
//!
//! Extends ranges resolve against whatever the store holds at build time, so
//! the exact versions and digests are written down next to the template. An
//! install carries its lockfile with it, which is what makes a template built
//! months ago resolve the same bases it was built against.

use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub const LOCKFILE_NAME: &str = "lockfile.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedBase {
    pub name: String,
    pub version: String,
    pub requirement: String,
    pub digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateLockfile {
    pub template: String,
    pub digest: String,
    #[serde(default)]
    pub bases: Vec<LockedBase>,
}

pub fn write_lockfile(
    template_dir: &Path,
    name: &str,
    version: &str,
    digest: &str,
    bases: &[LockedBase],
) -> Result<()> {
    let lockfile = TemplateLockfile {
        template: format!("{name}@{version}"),
        digest: digest.to_string(),
        bases: bases.to_vec(),
    };
    crate::fsutil::write_file_atomic(
        &template_dir.join(LOCKFILE_NAME),
        &serde_json::to_vec_pretty(&lockfile)?,
        0o600,
    )
    .with_context(|| format!("failed to write {}", template_dir.display()))?;
    Ok(())
}

pub fn read_lockfile(template_dir: &Path) -> Result<Option<TemplateLockfile>> {
    let path = template_dir.join(LOCKFILE_NAME);
    match std::fs::read(&path) {
        Ok(raw) => Ok(Some(serde_json::from_slice(&raw)?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to read {}", path.display())),
    }
}
