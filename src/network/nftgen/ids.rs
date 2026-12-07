use super::*;

/// Rule ids in generator order (denies first across layers). The insertion
/// gate maps `netd`'s rule attribution to per-rule sets through this:
/// position `i` feeds `allowed_v4_{i}`/`allowed_v6_{i}`. Includes rules
/// with no T1 footprint; their indices simply never receive insertions.
pub fn rule_ids_in_order(policy: &Policy) -> Vec<String> {
    ordered_rules(policy)
        .iter()
        .map(|rule| rule.id.clone())
        .collect()
}

/// The dynamic sets one insertion lands in: the rule's per-rule sets, or
/// the shared default sets when the decision came from the default.
pub fn insertion_sets(rule_index: Option<usize>) -> (String, String) {
    match rule_index {
        Some(index) => (dynamic_set("v4", index), dynamic_set("v6", index)),
        None => ("allowed_v4".to_string(), "allowed_v6".to_string()),
    }
}

/// Every allow-list reference in render order (layer authority then
/// document order), as `list:<reference>` strings matching the
/// decision terminal. Deny lists admit nothing, so they need no sets.
/// The generator and the insertion mapping both walk this, so indices
/// agree exactly like `ordered_rules`.
pub fn list_ids_in_order(policy: &Policy) -> Vec<String> {
    let mut ids = Vec::new();
    for layer in [
        Layer::System,
        Layer::Project,
        Layer::Template,
        Layer::Workspace,
    ] {
        let Some(layer_policy) = policy.layers.get(&layer) else {
            continue;
        };
        for list in &layer_policy.lists {
            if list.action == Action::Allow {
                ids.push(format!("list:{}", list.reference));
            }
        }
    }
    ids
}

/// The dynamic sets one list admission lands in, per allow-list index.
pub fn list_insertion_sets(index: usize) -> (String, String) {
    (format!("list_v4_{index}"), format!("list_v6_{index}"))
}
