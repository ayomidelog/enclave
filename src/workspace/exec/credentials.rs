//! The credentials a command runs with, and keeping them out of its output.
//!
//! Both halves are about the same thing: what a command inside a workspace was
//! given, and where that value may travel afterwards. The refresh is what makes
//! the answer current, and the scrub is what stops the answer leaving with the
//! output.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};

use super::WorkspaceMetadata;

/// Re-resolve the workspace's credentials and write them into its namespace.
///
/// A failure here fails the command rather than running it with whatever the
/// workspace happens to hold: the reason to rewrite the files is that the store
/// may have changed, and a command that ran with a credential the store no longer
/// has is the case this exists to prevent.
pub(super) fn refresh(
    state_dir: &Path,
    workspace: &WorkspaceMetadata,
    runtime_pid: u32,
) -> Result<Vec<crate::auth::WorkspaceAuthToken>> {
    let manager = crate::auth::AuthManager::new(state_dir.to_path_buf());
    let target = crate::auth::WorkspaceAuthTarget {
        sandbox_id: &workspace.sandbox_id,
        workspace_id: &workspace.id,
        owner: workspace.owner.as_deref(),
    };
    let workspace_rootfs = format!("/proc/{runtime_pid}/root");
    manager.inject_workspace_auth(
        &workspace_rootfs,
        &target,
        &workspace.auth_providers,
        &workspace.env_tokens,
    )
}

/// Resolve the per-command secret references for one command.
///
/// A reference with no stored value fails the command rather than running it
/// without the credential the caller asked for. That is the opposite of a
/// workspace declaration, which may legitimately be absent and simply omit the
/// variable.
pub(super) fn resolve_exec_secrets(
    state_dir: &Path,
    workspace: &WorkspaceMetadata,
    secrets: &[super::WorkspaceExecSecret],
) -> Result<Vec<crate::auth::WorkspaceAuthToken>> {
    if secrets.is_empty() {
        return Ok(Vec::new());
    }
    let manager = crate::auth::AuthManager::new(state_dir.to_path_buf());
    let mut resolved = Vec::with_capacity(secrets.len());
    for secret in secrets {
        let token = manager
            .resolve_exec_secret(workspace.owner.as_deref(), &secret.name, &secret.source)?
            .ok_or_else(|| {
                crate::error::coded(
                    crate::error::ErrorCode::InvalidRequest,
                    format!(
                        "secret '{}' from '{}' has no stored value",
                        secret.name, secret.source
                    ),
                )
            })?;
        if resolved
            .iter()
            .any(|existing: &crate::auth::WorkspaceAuthToken| existing.env_var == token.env_var)
        {
            return Err(crate::error::coded(
                crate::error::ErrorCode::InvalidRequest,
                format!("secret '{}' is requested more than once", secret.name),
            ));
        }
        resolved.push(token);
    }
    Ok(resolved)
}

/// Every value scrubbed from the persisted records of one command: the
/// injected tokens plus the caller-supplied env values and stdin, each of
/// which can surface in captured output or in the recorded argv. Files are
/// never shown raw, so over-scrubbing them is safe and under-scrubbing
/// them leaks.
pub(super) fn scrub_set(
    injected: &[crate::auth::WorkspaceAuthToken],
    env: &[(String, String)],
    stdin: Option<&[u8]>,
) -> Vec<String> {
    let mut values: Vec<String> = injected
        .iter()
        .map(|credential| credential.token.clone())
        .collect();
    values.extend(env.iter().map(|(_, value)| value.clone()));
    if let Some(stdin) = stdin {
        values.push(String::from_utf8_lossy(stdin).into_owned());
    }
    values
        .into_iter()
        .filter(|value| !value.is_empty())
        .collect()
}

/// The values scrubbed from the copy returned to the caller: the injected
/// tokens, which the caller may never have seen.
///
/// Caller-supplied env and stdin are deliberately absent: the caller sent
/// those bytes and expects them back, so redacting them would break `echo`
/// and `cat`. Returning the caller's own bytes to the caller is not a
/// leak; persisting them where others can read them would be, and the
/// records above already cover that.
pub(super) fn output_scrub_set(injected: &[crate::auth::WorkspaceAuthToken]) -> Vec<String> {
    injected
        .iter()
        .map(|credential| credential.token.clone())
        .filter(|token| !token.is_empty())
        .collect()
}

/// Replace every known value in `text` with `[REDACTED]`.
///
/// The values are the ones the command was actually run with, so a workspace is
/// scrubbed of the credentials it held rather than of the ones it was configured
/// with. This is separate from the audit below because the two answer different
/// questions: a caller can ask to see the unscrubbed output, but nothing in the tree
/// may write a token into a file, so the log is always given the scrubbed copy.
/// A secret embedded literally in argv is only scrubbed when the same value
/// travelled another channel; argv alone gives the daemon nothing to match on.
pub(super) fn redact(values: &[String], text: &str) -> String {
    if values.is_empty() {
        return text.to_string();
    }
    crate::auth::scrub_secrets(text, values)
}

/// Record that each credential reached the command.
///
/// This is the event an operator asking "when was this credential used" wants. It is
/// recorded whether or not the value appeared in the output, because the credential
/// was available to the command either way, and it is recorded for an unscrubbed
/// command too, because the credential was still used.
pub(super) fn record_injection(
    state_dir: &Path,
    workspace: &WorkspaceMetadata,
    credentials: &[crate::auth::WorkspaceAuthToken],
) {
    if credentials.is_empty() {
        return;
    }
    let manager = crate::auth::AuthManager::new(state_dir.to_path_buf());
    let target = crate::auth::WorkspaceAuthTarget {
        sandbox_id: &workspace.sandbox_id,
        workspace_id: &workspace.id,
        owner: workspace.owner.as_deref(),
    };
    let names: Vec<String> = credentials
        .iter()
        .map(|credential| credential.name.clone())
        .collect();
    if let Err(err) = manager.audit_inject(&target, &names) {
        // A broken audit trail is reported rather than turned into a failed command:
        // the command ran, and the credential was used either way.
        tracing::warn!(
            "failed to record the auth injection for workspace {}: {err:#}",
            workspace.id
        );
    }
}

/// The credential values that must be scrubbed from a workspace's streamed output.
pub(crate) fn stream_secrets(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
) -> Result<(WorkspaceMetadata, Vec<String>)> {
    let workspace =
        crate::workspace::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let secrets = secrets_for_workspace(state_dir, &workspace);
    Ok((workspace, secrets))
}

pub(crate) fn secrets_for_workspace(
    state_dir: &Path,
    workspace: &WorkspaceMetadata,
) -> Vec<String> {
    let manager = crate::auth::AuthManager::new(state_dir.to_path_buf());
    manager
        .resolve_workspace_credentials(
            workspace.owner.as_deref(),
            &workspace.auth_providers,
            &workspace.env_tokens,
        )
        .into_iter()
        .map(|token| token.token)
        .filter(|token| !token.is_empty())
        .collect()
}

/// A scrubber that picks up credentials rotated while a stream is open.
///
/// The refresh is lazy and rate-limited: it runs before a chunk is scrubbed, so
/// an idle follow stream pays nothing, and an active stream re-resolves at most
/// once per second.
pub(crate) struct RotatingScrubber {
    scrubber: crate::auth::StreamingScrubber,
    state_dir: PathBuf,
    workspace: WorkspaceMetadata,
    checked: Instant,
}

impl RotatingScrubber {
    pub(crate) fn new(state_dir: &Path, workspace: WorkspaceMetadata, secrets: &[String]) -> Self {
        Self {
            scrubber: crate::auth::StreamingScrubber::new(secrets),
            state_dir: state_dir.to_path_buf(),
            workspace,
            checked: Instant::now(),
        }
    }

    pub(crate) fn push(&mut self, bytes: &[u8]) -> Vec<u8> {
        self.refresh();
        self.scrubber.push(bytes)
    }

    pub(crate) fn finish(&mut self) -> Vec<u8> {
        self.refresh();
        self.scrubber.finish()
    }

    fn refresh(&mut self) {
        if self.checked.elapsed() < Duration::from_secs(1) {
            return;
        }
        self.checked = Instant::now();
        let secrets = secrets_for_workspace(&self.state_dir, &self.workspace);
        self.scrubber.add_secrets(&secrets);
    }
}

/// The runtime pid a command has to run against, or why it cannot.
pub(super) fn running_runtime_pid(workspace: &WorkspaceMetadata) -> Result<u32> {
    workspace.runtime_pid.ok_or_else(|| {
        anyhow!(
            "workspace '{}' has no runtime pid; restart workspace",
            workspace.id
        )
    })
}
