use super::*;

/// Preset provenance: name plus the content version it was taken from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetRef {
    pub name: String,
    pub version: u32,
}

/// A preset that moved under an applied document: the name it was taken
/// from, the version recorded then, and the version shipping now (`None`
/// when the preset no longer exists). The document keeps enforcing what
/// it holds; drift is a report, never a silent upgrade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetDrift {
    pub name: String,
    pub applied_version: u32,
    pub current_version: Option<u32>,
}

/// Resolve a preset name to its bundle plus a provenance ref stamped with
/// the shipping content version.
pub fn resolve_preset(name: &str) -> Result<(RawPolicyBundle, PresetRef)> {
    match enclave_netpolicy::preset::preset(name) {
        Some(found) => Ok((
            (found.bundle)(),
            PresetRef {
                name: found.name.to_string(),
                version: found.version,
            },
        )),
        None => {
            let names: Vec<&str> = enclave_netpolicy::preset::PRESETS
                .iter()
                .map(|preset| preset.name)
                .collect();
            anyhow::bail!(
                "unknown preset '{name}'; known presets: {}",
                names.join(", ")
            )
        }
    }
}

/// Compare a stored document's preset provenance against the shipping
/// presets. `None` means no preset or no movement.
pub fn preset_drift(doc: &PolicyDocument) -> Option<PresetDrift> {
    let stored = doc.preset.as_ref()?;
    match enclave_netpolicy::preset::preset(&stored.name) {
        Some(current) if current.version == stored.version => None,
        Some(current) => Some(PresetDrift {
            name: stored.name.clone(),
            applied_version: stored.version,
            current_version: Some(current.version),
        }),
        None => Some(PresetDrift {
            name: stored.name.clone(),
            applied_version: stored.version,
            current_version: None,
        }),
    }
}
