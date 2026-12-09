//! Changing the policy: the default, and the allow and deny rules.

use std::path::Path;

use anyhow::{bail, Result};

use super::super::types::{Policy, PolicyRule};
use super::store::with_policy_mut;

pub fn set_default_allow(state_dir: &Path, default_allow: bool) -> Result<Policy> {
    with_policy_mut(state_dir, |policy| {
        policy.default_allow = default_allow;
        Ok(policy.clone())
    })
}

pub fn add_allow_rule(
    state_dir: &Path,
    uid: Option<u32>,
    action: &str,
    sandboxes: Vec<String>,
    workspaces: Vec<String>,
) -> Result<Policy> {
    upsert_rule(state_dir, uid, action, sandboxes, workspaces, true)
}

pub fn add_deny_rule(
    state_dir: &Path,
    uid: Option<u32>,
    action: &str,
    sandboxes: Vec<String>,
    workspaces: Vec<String>,
) -> Result<Policy> {
    upsert_rule(state_dir, uid, action, sandboxes, workspaces, false)
}

pub fn clear_rules(state_dir: &Path, uid: Option<u32>) -> Result<Policy> {
    with_policy_mut(state_dir, |policy| {
        if let Some(target_uid) = uid {
            policy.rules.retain(|rule| rule.uid != Some(target_uid));
        } else {
            policy.rules.clear();
        }
        Ok(policy.clone())
    })
}

fn upsert_rule(
    state_dir: &Path,
    uid: Option<u32>,
    action: &str,
    mut sandboxes: Vec<String>,
    mut workspaces: Vec<String>,
    is_allow: bool,
) -> Result<Policy> {
    validate_action_pattern(action)?;
    validate_scope_entries("sandboxes", &sandboxes)?;
    validate_scope_entries("workspaces", &workspaces)?;
    // Scopes are a set: sorted so the same scopes match one rule no matter
    // the order the caller lists them in.
    sandboxes.sort();
    sandboxes.dedup();
    workspaces.sort();
    workspaces.dedup();
    with_policy_mut(state_dir, |policy| {
        // A rule is its (uid, scopes): merging an action into a differently
        // scoped rule would silently broaden the older grant.
        let found = policy.rules.iter_mut().find(|rule| {
            rule.uid == uid && rule.sandboxes == sandboxes && rule.workspaces == workspaces
        });
        match found {
            Some(rule) => {
                if is_allow {
                    if !rule.allow.iter().any(|x| x == action) {
                        rule.allow.push(action.to_string());
                    }
                    rule.deny.retain(|x| x != action);
                } else {
                    if !rule.deny.iter().any(|x| x == action) {
                        rule.deny.push(action.to_string());
                    }
                    rule.allow.retain(|x| x != action);
                }
            }
            None => {
                let mut rule = PolicyRule {
                    uid,
                    allow: Vec::new(),
                    deny: Vec::new(),
                    sandboxes,
                    workspaces,
                };
                if is_allow {
                    rule.allow.push(action.to_string());
                } else {
                    rule.deny.push(action.to_string());
                }
                policy.rules.push(rule);
            }
        }
        Ok(policy.clone())
    })
}

fn validate_scope_entries(kind: &str, entries: &[String]) -> Result<()> {
    for entry in entries {
        if entry.is_empty() || entry.len() > 128 {
            bail!("{kind} scope entries must be 1-128 characters");
        }
        for c in entry.chars() {
            if !(c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' || c == '/') {
                bail!("{kind} scope entry {entry:?} contains invalid character '{c}'");
            }
        }
        let slashes = entry.bytes().filter(|byte| *byte == b'/').count();
        if kind == "sandboxes" && slashes > 0 {
            bail!("sandboxes scope entry {entry:?} must be an id or a name, not a pair");
        }
        if slashes > 1 || entry.starts_with('/') || entry.ends_with('/') {
            bail!("{kind} scope entry {entry:?} is not an id, a name, or a sandbox/workspace pair");
        }
    }
    Ok(())
}

fn validate_action_pattern(action: &str) -> Result<()> {
    if action.is_empty() || action.len() > 120 {
        bail!("action pattern must be 1-120 characters");
    }
    for c in action.chars() {
        if !(c.is_ascii_alphanumeric() || c == '.' || c == '*' || c == '_' || c == '-') {
            bail!("action pattern contains invalid character '{}'", c);
        }
    }
    Ok(())
}
