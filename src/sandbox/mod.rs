mod bootstrap;
mod cache;
pub mod cgroup;
mod features;
mod lifecycle;
mod mounts;
mod setup_cache;
mod template;
mod types;
mod util;

pub(crate) use bootstrap::{
    copy_dir_recursive as copy_rootfs_tree, ensure_rootfs_cache, has_rootfs_content,
    rootfs_cache_dir, BootstrapOutcome,
};
pub(crate) use cache::content_identity as rootfs_cache_content_identity;
pub(crate) use cache::register as register_rootfs_cache;
pub use lifecycle::{
    create_sandbox, create_sandbox_with_options, destroy_sandbox, destroy_sandbox_with_mode,
    exec_setup_command, init_storage, list_all_sandbox_items, list_sandbox_items, pause_sandbox,
    reconcile_runtime_state, resume_sandbox, sandbox_status, sandbox_status_light, start_sandbox,
    stop_sandbox, update_sandbox_limits, SandboxCreateOptions, SandboxDestroyReport,
};
pub(crate) use lifecycle::{persist_sandbox_metadata, persist_sandbox_metadata_with};
pub(crate) use mounts::ensure_rootfs_ready_for_workspace;
pub use template::{
    build_template as build_sandbox_template, list_templates as list_sandbox_templates,
    remove_template as remove_sandbox_template, SandboxTemplateInfo,
};
pub use types::{
    BootstrapMethod, MeshLink, RootfsTier, SandboxLimits, SandboxLimitsUpdate, SandboxListItem,
    SandboxMetadata, SandboxResizeReport, SandboxStatus, SandboxStatusReport,
    DEFAULT_DEBIAN_MIRROR, DEFAULT_DEBIAN_SUITE,
};
pub(crate) use util::validate_debootstrap_inputs;
pub use util::{
    effective_rootfs_path, ensure_sandbox_layout, normalize_sandbox_metadata, resolve_sandbox_id,
};
