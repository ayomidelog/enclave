use super::*;

#[test]
fn validate_name_rejects_dot_segments() {
    assert!(validate_name("devbox").is_ok());
    assert!(validate_name("name.with.dot").is_err());
    assert!(validate_name(".hidden").is_err());
}

#[test]
fn validate_debootstrap_inputs_rejects_untrusted_inputs() {
    assert!(validate_debootstrap_inputs("bookworm", "http://deb.debian.org/debian").is_ok());
    assert!(validate_debootstrap_inputs("bookworm", "https://").is_err());
    assert!(validate_debootstrap_inputs("bookworm", "file:///tmp/mirror").is_err());
    assert!(validate_debootstrap_inputs("bookworm", "http:// bad").is_err());
    assert!(validate_debootstrap_inputs("../bookworm", "http://deb.debian.org/debian").is_err());
}

#[test]
fn sandbox_names_resolve_inside_the_current_project() {
    let root =
        std::env::temp_dir().join(format!("enclave-sandbox-project-{}", uuid::Uuid::new_v4()));
    let default_dir = root.join("default");
    let alpha_dir = root.join("alpha");
    std::fs::create_dir_all(&default_dir).expect("default directory");
    std::fs::create_dir_all(&alpha_dir).expect("alpha directory");
    std::fs::write(alpha_dir.join("project"), "alpha\n").expect("project marker");

    let default = crate::sandbox::SandboxMetadata {
        id: "default-id".to_string(),
        name: "shared-name".to_string(),
        sandbox_path: default_dir.to_string_lossy().to_string(),
        ..crate::sandbox::SandboxMetadata::default()
    };
    let alpha = crate::sandbox::SandboxMetadata {
        id: "alpha-id".to_string(),
        name: "shared-name".to_string(),
        sandbox_path: alpha_dir.to_string_lossy().to_string(),
        ..crate::sandbox::SandboxMetadata::default()
    };
    let registry = crate::registry::Registry {
        version: crate::registry::REGISTRY_VERSION,
        generation: 0,
        sandboxes: [
            (
                default.id.clone(),
                crate::registry::RegistrySandbox {
                    metadata: default,
                    workspaces: Default::default(),
                },
            ),
            (
                alpha.id.clone(),
                crate::registry::RegistrySandbox {
                    metadata: alpha,
                    workspaces: Default::default(),
                },
            ),
        ]
        .into_iter()
        .collect(),
    };

    let _alpha_scope = crate::project::ProjectScope::enter(Some("alpha"));
    assert_eq!(
        resolve_sandbox_id(&registry, "shared-name").expect("alpha name"),
        "alpha-id"
    );
    drop(_alpha_scope);
    assert_eq!(
        resolve_sandbox_id(&registry, "shared-name").expect("default name"),
        "default-id"
    );

    let _ = std::fs::remove_dir_all(root);
}
