//! The authorization decision for one request.

use std::path::Path;

use anyhow::{bail, Result};

use super::decision::{evaluate_policy_decision, RequestScope, ScopeIdentity};
use super::store::load_policy;

/// The actions that are not authorized.
///
/// An action belongs here only if it reads state and changes nothing. Everything
/// that changes host state goes through [`authorize`]. The list is an array rather
/// than a `matches!` so that adding to it is a visible edit with a test that fails
/// until the new entry is justified, because the failure mode of a name arriving
/// here by accident is an action that any local user can run.
pub(super) const POLICY_EXEMPT_ACTIONS: &[&str] =
    &["ping", "shutdown", "daemon.health", "policy.get"];

/// The actions only root may run, whoever the policy says otherwise.
///
/// Two families live here. The `policy.*` actions decide the policy itself:
/// letting them be authorized by the policy they edit is circular, so the
/// check has to be independent of the file. The snapshot/template
/// export/import actions read and write arbitrary daemon-host paths, which
/// is root-equivalent filesystem access no policy grant should confer;
/// non-root callers use the streaming archive endpoints instead, where
/// the client reads and writes its own files. Root is already
/// unconditionally allowed every other action, so this adds no restriction
/// an operator would notice.
pub(super) const ROOT_ONLY_ACTIONS: &[&str] = &[
    "policy.set_default",
    "policy.allow",
    "policy.deny",
    "policy.clear",
    "workspace.snapshot.export",
    "workspace.snapshot.import",
    "template.export",
    "template.import",
];

pub(super) fn is_policy_exempt(action: &str) -> bool {
    POLICY_EXEMPT_ACTIONS.contains(&action)
}

pub(super) fn is_root_only(action: &str) -> bool {
    ROOT_ONLY_ACTIONS.contains(&action)
}

pub fn authorize(state_dir: &Path, uid: u32, action: &str) -> Result<()> {
    authorize_scoped(state_dir, uid, action, None, None)
}

/// Authorize one request against the policy, honouring sandbox/workspace
/// scopes. The selectors are resolved to canonical ids and names so a rule
/// for `devbox` also matches a caller spelling its id: matching the raw
/// selector alone would let callers dodge deny rules by spelling alone.
pub fn authorize_scoped(
    state_dir: &Path,
    uid: u32,
    action: &str,
    sandbox: Option<&str>,
    workspace: Option<&str>,
) -> Result<()> {
    if uid == 0 {
        tracing::info!("policy audit: allowing action '{}' for root uid 0", action);
        return Ok(());
    }

    if is_root_only(action) {
        bail!(
            "policy denied action '{}' for uid {}: this action changes the policy itself and is restricted to root",
            action,
            uid
        );
    }

    if is_policy_exempt(action) {
        return Ok(());
    }

    let policy = load_policy(state_dir)?;
    let scope = resolve_scope(state_dir, &policy, sandbox, workspace);
    match evaluate_policy_decision(&policy, uid, action, &scope) {
        Some(true) => Ok(()),
        Some(false) => bail!("policy denied action '{}' for uid {}", action, uid),
        None if policy.default_allow => Ok(()),
        None => bail!(
            "policy denied action '{}' for uid {} (default deny)",
            action,
            uid
        ),
    }
}

/// Resolve the request's selectors to canonical identities, but only when a
/// rule actually carries scopes: unscoped policies pay no registry read.
///
/// An unresolvable selector resolves to itself, so rules can still name it
/// and the request fails later with not-found rather than here with denied.
fn resolve_scope(
    state_dir: &Path,
    policy: &super::super::types::Policy,
    sandbox: Option<&str>,
    workspace: Option<&str>,
) -> RequestScope {
    let needs_scopes = policy
        .rules
        .iter()
        .any(|rule| !rule.sandboxes.is_empty() || !rule.workspaces.is_empty());
    if !needs_scopes {
        return RequestScope::default();
    }
    let Some(sandbox_selector) = sandbox else {
        return RequestScope::default();
    };
    let resolved: Result<Option<(ScopeIdentity, Option<ScopeIdentity>)>> =
        crate::registry::with_registry(state_dir, |registry| {
            let (sandbox_id, sandbox_name, sandbox_record) =
                match resolve_sandbox(registry, sandbox_selector) {
                    Some(found) => found,
                    None => return Ok(None),
                };
            let workspace_identity = workspace
                .and_then(|selector| resolve_workspace(sandbox_record, selector))
                .map(|(id, name)| ScopeIdentity { id, name });
            Ok(Some((
                ScopeIdentity {
                    id: sandbox_id,
                    name: sandbox_name,
                },
                workspace_identity,
            )))
        });
    match resolved {
        Ok(Some((sandbox_identity, workspace_identity))) => RequestScope {
            sandbox: Some(sandbox_identity),
            workspace: workspace_identity,
        },
        _ => RequestScope {
            sandbox: Some(ScopeIdentity {
                id: sandbox_selector.to_string(),
                name: sandbox_selector.to_string(),
            }),
            workspace: workspace.map(|selector| ScopeIdentity {
                id: selector.to_string(),
                name: selector.to_string(),
            }),
        },
    }
}

fn resolve_sandbox<'r>(
    registry: &'r crate::registry::Registry,
    selector: &str,
) -> Option<(String, String, &'r crate::registry::RegistrySandbox)> {
    if let Some(record) = registry.sandboxes.get(selector) {
        return Some((selector.to_string(), record.metadata.name.clone(), record));
    }
    registry
        .sandboxes
        .iter()
        .find(|(_, record)| record.metadata.name == selector)
        .map(|(id, record)| (id.clone(), record.metadata.name.clone(), record))
}

fn resolve_workspace(
    sandbox: &crate::registry::RegistrySandbox,
    selector: &str,
) -> Option<(String, String)> {
    if let Some(record) = sandbox.workspaces.get(selector) {
        return Some((selector.to_string(), record.name.clone()));
    }
    sandbox
        .workspaces
        .iter()
        .find(|(_, record)| record.name == selector)
        .map(|(id, record)| (id.clone(), record.name.clone()))
}
