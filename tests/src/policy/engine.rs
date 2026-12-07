use super::authorize::{is_policy_exempt, is_root_only, POLICY_EXEMPT_ACTIONS, ROOT_ONLY_ACTIONS};
use super::decision::{evaluate_policy_decision, RequestScope, ScopeIdentity};
use crate::policy::types::Policy;
use crate::policy::types::PolicyRule;

fn unscoped() -> RequestScope {
    RequestScope::default()
}

fn scope(sandbox_id: &str, sandbox_name: &str) -> RequestScope {
    RequestScope {
        sandbox: Some(ScopeIdentity {
            id: sandbox_id.to_string(),
            name: sandbox_name.to_string(),
        }),
        workspace: None,
    }
}

fn workspace_scope(
    sandbox_id: &str,
    sandbox_name: &str,
    workspace_id: &str,
    workspace_name: &str,
) -> RequestScope {
    RequestScope {
        sandbox: Some(ScopeIdentity {
            id: sandbox_id.to_string(),
            name: sandbox_name.to_string(),
        }),
        workspace: Some(ScopeIdentity {
            id: workspace_id.to_string(),
            name: workspace_name.to_string(),
        }),
    }
}

#[test]
fn uid_specific_deny_overrides_wildcard_allow() {
    let policy = Policy {
        default_allow: false,
        rules: vec![
            PolicyRule {
                uid: None,
                allow: vec!["sandbox.*".to_string()],
                deny: vec![],
                sandboxes: vec![],
                workspaces: vec![],
            },
            PolicyRule {
                uid: Some(1000),
                allow: vec![],
                deny: vec!["sandbox.destroy".to_string()],
                sandboxes: vec![],
                workspaces: vec![],
            },
        ],
        ..Policy::default()
    };

    let decision = evaluate_policy_decision(&policy, 1000, "sandbox.destroy", &unscoped());
    assert_eq!(decision, Some(false));
}

#[test]
fn deny_precedence_within_rule_group() {
    let policy = Policy {
        default_allow: false,
        rules: vec![PolicyRule {
            uid: Some(1000),
            allow: vec!["workspace.*".to_string()],
            deny: vec!["workspace.destroy".to_string()],
            sandboxes: vec![],
            workspaces: vec![],
        }],
        ..Policy::default()
    };

    assert_eq!(
        evaluate_policy_decision(&policy, 1000, "workspace.destroy", &unscoped()),
        Some(false)
    );
    assert_eq!(
        evaluate_policy_decision(&policy, 1000, "workspace.status", &unscoped()),
        Some(true)
    );
}

#[test]
fn default_deny_without_matching_rules() {
    let policy = Policy {
        default_allow: false,
        rules: vec![],
        ..Policy::default()
    };

    assert_eq!(
        evaluate_policy_decision(&policy, 1000, "sandbox.list", &unscoped()),
        None
    );
}

#[test]
fn sandbox_scoped_rules_match_ids_and_names_only() {
    let policy = Policy {
        default_allow: false,
        rules: vec![PolicyRule {
            uid: Some(1000),
            allow: vec!["workspace.*".to_string()],
            deny: vec![],
            sandboxes: vec!["devbox".to_string()],
            workspaces: vec![],
        }],
        ..Policy::default()
    };

    // A caller spelling the id is still inside a name-scoped grant.
    assert_eq!(
        evaluate_policy_decision(
            &policy,
            1000,
            "workspace.exec",
            &workspace_scope("devbox-abc123", "devbox", "app-def456", "app")
        ),
        Some(true)
    );
    // Another sandbox is outside the grant.
    assert_eq!(
        evaluate_policy_decision(
            &policy,
            1000,
            "workspace.exec",
            &workspace_scope("other-000000", "other", "app-def456", "app")
        ),
        None
    );
    // A scoped grant never matches a request that names no sandbox.
    assert_eq!(
        evaluate_policy_decision(&policy, 1000, "workspace.exec", &unscoped()),
        None
    );
}

#[test]
fn workspace_scopes_match_pairs_and_bare_names() {
    let policy = Policy {
        default_allow: false,
        rules: vec![
            PolicyRule {
                uid: Some(1000),
                allow: vec!["workspace.exec".to_string()],
                deny: vec![],
                sandboxes: vec![],
                workspaces: vec!["devbox/app".to_string()],
            },
            PolicyRule {
                uid: Some(1001),
                allow: vec!["workspace.exec".to_string()],
                deny: vec![],
                sandboxes: vec![],
                workspaces: vec!["shared".to_string()],
            },
        ],
        ..Policy::default()
    };

    // The pair pins both sides.
    assert_eq!(
        evaluate_policy_decision(
            &policy,
            1000,
            "workspace.exec",
            &workspace_scope("devbox-abc123", "devbox", "app-def456", "app")
        ),
        Some(true)
    );
    assert_eq!(
        evaluate_policy_decision(
            &policy,
            1000,
            "workspace.exec",
            &workspace_scope("other-000000", "other", "app-def456", "app")
        ),
        None
    );
    // A bare name matches that workspace in any sandbox.
    assert_eq!(
        evaluate_policy_decision(
            &policy,
            1001,
            "workspace.exec",
            &workspace_scope("other-000000", "other", "shared-111111", "shared")
        ),
        Some(true)
    );
    // A sandbox-level request carries no workspace, so workspace rules skip it.
    assert_eq!(
        evaluate_policy_decision(
            &policy,
            1001,
            "workspace.exec",
            &scope("other-000000", "other")
        ),
        None
    );
}

#[test]
fn scoped_deny_beats_unscoped_allow() {
    let policy = Policy {
        default_allow: false,
        rules: vec![
            PolicyRule {
                uid: Some(1000),
                allow: vec!["workspace.*".to_string()],
                deny: vec![],
                sandboxes: vec![],
                workspaces: vec![],
            },
            PolicyRule {
                uid: Some(1000),
                allow: vec![],
                deny: vec!["workspace.exec".to_string()],
                sandboxes: vec!["prod-999999".to_string()],
                workspaces: vec![],
            },
        ],
        ..Policy::default()
    };

    assert_eq!(
        evaluate_policy_decision(
            &policy,
            1000,
            "workspace.exec",
            &workspace_scope("prod-999999", "prod", "app-1", "app")
        ),
        Some(false)
    );
    assert_eq!(
        evaluate_policy_decision(
            &policy,
            1000,
            "workspace.exec",
            &workspace_scope("devbox-abc123", "devbox", "app-1", "app")
        ),
        Some(true)
    );
}

/// Only an action that reads state and changes nothing may skip authorization.
///
/// The exempt list is the whole of the policy engine's blind spot: an action on it
/// runs for any local user with no rule consulted. The assertion is on the exact
/// contents rather than on a sample, so a name added to the list fails this test
/// until someone writes down why that action changes nothing.
#[test]
fn only_read_only_actions_are_exempt_from_policy() {
    assert_eq!(
        POLICY_EXEMPT_ACTIONS,
        &["ping", "shutdown", "daemon.health", "policy.get"],
        "an action was added to or removed from the policy exempt list; every entry \
         has to read state and change nothing, and nothing that changes host state \
         may be here"
    );
}

/// The actions that decide the policy are restricted to root.
///
/// Authorizing them against the policy they edit would be circular: a rule allowing
/// `policy.allow` would let its holder grant itself every other action. The assertion
/// is on the exact contents for the same reason the exempt list's is: adding a name
/// here silently takes an action away from every non-root caller, and removing one
/// hands the policy to whoever holds it.
#[test]
fn the_policy_is_only_editable_by_root() {
    assert_eq!(
        ROOT_ONLY_ACTIONS,
        &[
            "policy.set_default",
            "policy.allow",
            "policy.deny",
            "policy.clear",
            "workspace.snapshot.export",
            "workspace.snapshot.import",
            "template.export",
            "template.import",
        ],
        "the set of actions only root may run changed"
    );
    for action in ROOT_ONLY_ACTIONS {
        assert!(
            !is_policy_exempt(action),
            "{action} is root-only, so it must not also be exempt from the check"
        );
    }
    // Reading the policy is not editing it, so it stays available to whoever the
    // policy allows to reach the daemon.
    assert!(!is_root_only("policy.get"));
}

/// An action that changes host state must not be exempt.
///
/// The names are the protocol strings a client sends, which are a stable contract,
/// so this does not depend on the daemon's action enum being visible here.
#[test]
fn actions_that_change_host_state_are_authorized() {
    for action in [
        "init",
        "sandbox.create",
        "sandbox.start",
        "sandbox.stop",
        "sandbox.pause",
        "sandbox.resume",
        "sandbox.destroy",
        "sandbox.wipe",
        "sandbox.remove",
        "sandbox.exec_setup",
        "workspace.create",
        "workspace.start",
        "workspace.start_many",
        "workspace.stop",
        "workspace.destroy",
        "workspace.wipe",
        "workspace.remove",
        "workspace.update",
        "workspace.resize",
        "workspace.exec",
        "workspace.cp",
        "workspace.port.publish",
        "workspace.port.unpublish",
        "workspace.snapshot",
        "workspace.restore",
        "workspace.snapshot.gc",
        "workspace.snapshot.export",
        "workspace.snapshot.import",
        "registry.repair",
        "daemon.doctor.repair",
    ] {
        assert!(
            !is_policy_exempt(action),
            "{action} changes host state and must be authorized, not exempt"
        );
    }
}
