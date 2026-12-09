//! `auth rewrap`: re-seal every stored token under the current key version.

use anyhow::{bail, Result};

use crate::auth::{AuthManager, RewrapOutcome};
use crate::cli::RewrapArgs;
use crate::commands::{emit_json, is_json};

pub(crate) fn run(manager: &AuthManager, _args: &RewrapArgs) -> Result<()> {
    let outcomes = manager.rewrap_tokens()?;
    let mut rewrapped = 0usize;
    let mut already_current = 0usize;
    let mut failed: Vec<String> = Vec::new();
    for entry in &outcomes {
        match &entry.outcome {
            RewrapOutcome::Rewrapped => rewrapped += 1,
            RewrapOutcome::AlreadyCurrent => already_current += 1,
            RewrapOutcome::Failed(reason) => {
                failed.push(format!("{}: {reason}", entry.name));
            }
        }
    }
    if is_json() {
        return emit_json(serde_json::json!({
            "rewrapped": rewrapped,
            "already_current": already_current,
            "failed": failed,
        }));
    }
    println!(
        "rewrapped {rewrapped} token(s); {already_current} already current; {} failed",
        failed.len()
    );
    for failure in &failed {
        println!("  failed: {failure}");
    }
    if failed.is_empty() {
        Ok(())
    } else {
        bail!(
            "{} token(s) could not be re-sealed; fix the keyring and rerun `auth rewrap`",
            failed.len()
        )
    }
}
