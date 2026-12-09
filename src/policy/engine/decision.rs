//! Deciding whether a policy allows an action.
//!
//! The rules are two lists, and the decision is made in a fixed order so it does not
//! depend on the order rules were added: a uid-specific rule beats a wildcard one, and
//! a deny beats an allow at the same specificity. A rule further matches only when
//! its scopes contain the request's sandbox and workspace; a scoped rule never
//! matches a request that names no sandbox, so a grant for one sandbox cannot
//! leak into host-wide actions.

use super::super::types::{Policy, PolicyRule};

pub(super) fn matches_pattern(pattern: &str, action: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return action.starts_with(prefix);
    }
    action == pattern
}

/// The sandbox/workspace a request targets, each as canonical id and name.
#[derive(Debug, Clone, Default)]
pub(super) struct RequestScope {
    pub sandbox: Option<ScopeIdentity>,
    pub workspace: Option<ScopeIdentity>,
}

#[derive(Debug, Clone)]
pub(super) struct ScopeIdentity {
    pub id: String,
    pub name: String,
}

pub(super) fn evaluate_policy_decision(
    policy: &Policy,
    uid: u32,
    action: &str,
    scope: &RequestScope,
) -> Option<bool> {
    if let Some(decision) = evaluate_rule_group(
        policy.rules.iter().filter(|rule| rule.uid == Some(uid)),
        action,
        scope,
    ) {
        return Some(decision);
    }
    evaluate_rule_group(
        policy.rules.iter().filter(|rule| rule.uid.is_none()),
        action,
        scope,
    )
}

pub(super) fn evaluate_rule_group<'a, I>(
    rules: I,
    action: &str,
    scope: &RequestScope,
) -> Option<bool>
where
    I: Iterator<Item = &'a PolicyRule>,
{
    let mut allow_matched = false;
    for rule in rules {
        if !rule_matches_scope(rule, scope) {
            continue;
        }
        if rule
            .deny
            .iter()
            .any(|pattern| matches_pattern(pattern, action))
        {
            return Some(false);
        }
        if rule
            .allow
            .iter()
            .any(|pattern| matches_pattern(pattern, action))
        {
            allow_matched = true;
        }
    }
    if allow_matched {
        Some(true)
    } else {
        None
    }
}

fn rule_matches_scope(rule: &PolicyRule, scope: &RequestScope) -> bool {
    if !rule.sandboxes.is_empty() {
        let Some(sandbox) = scope.sandbox.as_ref() else {
            return false;
        };
        if !rule
            .sandboxes
            .iter()
            .any(|entry| entry == &sandbox.id || entry == &sandbox.name)
        {
            return false;
        }
    }
    if !rule.workspaces.is_empty() {
        let (Some(sandbox), Some(workspace)) = (scope.sandbox.as_ref(), scope.workspace.as_ref())
        else {
            return false;
        };
        if !rule
            .workspaces
            .iter()
            .any(|entry| workspace_entry_matches(entry, sandbox, workspace))
        {
            return false;
        }
    }
    true
}

/// Whether one workspace scope entry matches the request. A bare id or name
/// matches that workspace in any sandbox; a `sandbox/workspace` pair pins both.
fn workspace_entry_matches(
    entry: &str,
    sandbox: &ScopeIdentity,
    workspace: &ScopeIdentity,
) -> bool {
    if entry == workspace.id || entry == workspace.name {
        return true;
    }
    let Some((entry_sandbox, entry_workspace)) = entry.split_once('/') else {
        return false;
    };
    (entry_sandbox == sandbox.id || entry_sandbox == sandbox.name)
        && (entry_workspace == workspace.id || entry_workspace == workspace.name)
}
