use super::*;

/// Workspaces whose stored policy references `name` (`sandbox/workspace
/// (reference)` labels), optionally narrowed to one exact version.
/// Channel references count for every version: a channel move, not a
/// version delete, is how policies leave them.
pub fn list_references(state_dir: &Path, name: &str, version: Option<&str>) -> Vec<String> {
    let mut refs = Vec::new();
    let found = crate::registry::with_registry(state_dir, |registry| {
        let mut found = Vec::new();
        for (sandbox, entry) in registry.sandboxes.iter() {
            for (workspace, meta) in entry.workspaces.iter() {
                let Ok(Some(doc)) = crate::network::policy_doc::read_doc(std::path::Path::new(
                    &meta.workspace_path,
                )) else {
                    continue;
                };
                for layer in doc.bundle.layers.values() {
                    for list in &layer.lists {
                        let Some((list_name, reference)) = split_reference(&list.reference) else {
                            continue;
                        };
                        if list_name != name {
                            continue;
                        }
                        let pinned = match version {
                            None => true,
                            Some(want) => reference == want,
                        };
                        if pinned {
                            found.push(format!("{sandbox}/{workspace} ({})", list.reference));
                        }
                    }
                }
            }
        }
        Ok(found)
    });
    if let Ok(found) = found {
        refs = found;
    }
    refs.sort();
    refs.dedup();
    refs
}

/// Rewrite every list reference in the bundle to its exact resolved
/// version (`name@channel` → `name@N`). netd only ever sees exact
/// versions; channels resolve here, daemon-side, at every apply, so a
/// channel move takes effect on the next push of the referencing
/// policy. Unresolvable references fail the apply closed.
pub fn rewrite_refs_to_exact(
    state_dir: &Path,
    bundle: &mut enclave_netpolicy::compiler::RawPolicyBundle,
) -> Result<()> {
    for layer in bundle.layers.values_mut() {
        for list in &mut layer.lists {
            let (name, reference) = split_reference(&list.reference)
                .ok_or_else(|| anyhow::anyhow!("malformed list reference '{}'", list.reference))?;
            let resolved = resolve(state_dir, &name, &reference)?;
            list.reference = format!("{}@{}", resolved.name, resolved.version);
        }
    }
    Ok(())
}

/// Split `name@version-or-channel` into its halves.
pub fn split_reference(reference: &str) -> Option<(String, String)> {
    let (name, version) = reference.split_once('@')?;
    if name.is_empty() || version.is_empty() || !valid_name(name) {
        return None;
    }
    Some((name.to_string(), version.to_string()))
}
