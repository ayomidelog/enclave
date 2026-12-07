use super::*;

/// One named policy set inside a workspace definition (hermetic
/// phase switching): a validated workspace-layer bundle the workspace
/// swaps to atomically with `profile use`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyProfile {
    pub name: String,
    pub bundle: RawPolicyBundle,
    pub saved_at: String,
}

fn profiles_dir(workspace_path: &Path) -> PathBuf {
    workspace_path.join("netpolicy-profiles")
}

fn profile_path(workspace_path: &Path, name: &str) -> PathBuf {
    profiles_dir(workspace_path).join(format!("{name}.json"))
}

/// Save (or replace) a named policy set. The bundle validates like a
/// stored document, so `use` can never fail on a saved profile.
pub fn save_profile(
    state_dir: &Path,
    workspace_path: &Path,
    name: &str,
    bundle: RawPolicyBundle,
    admin: AdminFlags,
) -> Result<PolicyProfile> {
    if !crate::network::lists::valid_name(name) {
        anyhow::bail!("invalid profile name '{name}'");
    }
    validate_candidate(state_dir, workspace_path, &bundle, admin)?;
    crate::fsutil::with_file_lock(&lock_path(workspace_path), || {
        std::fs::create_dir_all(profiles_dir(workspace_path))?;
        let profile = PolicyProfile {
            name: name.to_string(),
            bundle,
            saved_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        };
        let path = profile_path(workspace_path, name);
        crate::fsutil::write_file_atomic(&path, &serde_json::to_vec_pretty(&profile)?, 0o600)
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(profile)
    })
}

/// Read one named policy set, or `None` when the workspace has none
/// by that name.
pub fn read_profile(workspace_path: &Path, name: &str) -> Result<Option<PolicyProfile>> {
    if !crate::network::lists::valid_name(name) {
        anyhow::bail!("invalid profile name '{name}'");
    }
    match std::fs::read(profile_path(workspace_path, name)) {
        Ok(raw) => {
            Ok(Some(serde_json::from_slice(&raw).with_context(|| {
                format!("failed to parse profile '{name}'")
            })?))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to read profile '{name}'")),
    }
}

/// Every saved policy set name, sorted.
pub fn list_profiles(workspace_path: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(profiles_dir(workspace_path)) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(stem) = name.strip_suffix(".json") else {
            continue;
        };
        if crate::network::lists::valid_name(stem) {
            names.push(stem.to_string());
        }
    }
    names.sort();
    names
}
