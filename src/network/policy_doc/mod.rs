//! New-model policy documents and applied state, one pair per workspace.
//!
//! `netpolicy.json` is the source of truth the operator (or Enclavefile)
//! writes: a workspace-layer bundle, an optional preset provenance, and a
//! generation that increments on every mutation. `netpolicy-applied.json`
//! is derived state the apply path rewrites: what generation is live in
//! the kernel and `netd`, with the digests the reconciler re-verifies and
//! the rule order the insertion gate maps attribution through.
//!
//! Absence of the document means the old model owns the workspace: nothing
//! here runs, and behavior is byte-identical to before the document
//! existed.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use enclave_netpolicy::compiler::{compile, CompileError, CompiledPolicy, RawPolicyBundle};
use enclave_netpolicy::policy::{AdminFlags, Layer, Mode, RawLayerDocument};
use serde::{Deserialize, Serialize};

mod docs;
mod presets;
mod profiles;
mod validate;

pub(super) use docs::lock_path;
#[cfg(test)]
pub use docs::needs_dynamic_sets;
pub use docs::{
    clear_doc, explicit_proxy_env, read_applied, read_doc, select_backend, store_doc,
    write_applied, AppliedBackend, AppliedPolicy, PolicyDocument,
};
#[cfg(test)]
pub(crate) use docs::{explicit_proxy_env_with, select_backend_with};
#[cfg(test)]
pub use presets::PresetDrift;
pub use presets::{preset_drift, resolve_preset, PresetRef};
pub use profiles::{list_profiles, read_profile, save_profile};
pub use validate::{
    compile_for_apply, doc_digest, invalid_report, validate_bundle, validate_candidate,
    validate_for_apply, validate_list_refs,
};

#[cfg(test)]
#[path = "../../../tests/src/network/policy_doc.rs"]
mod tests;
