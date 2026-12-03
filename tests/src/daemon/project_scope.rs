use super::*;
use crate::project::{ProjectCatalog, ProjectQuotas};

fn catalog() -> (std::path::PathBuf, ProjectCatalog) {
    let path = std::env::temp_dir().join(format!(
        "enclave-project-authorize-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&path).expect("create state dir");
    let catalog = ProjectCatalog::load(&path).expect("load catalog");
    (path, catalog)
}

#[test]
fn denials_name_the_required_capability() {
    let (dir, catalog) = catalog();
    catalog
        .create("alpha", ProjectQuotas::default(), Some(41))
        .expect("create project");

    let error = authorize(&catalog, "alpha", 42, "workspace.exec").expect_err("non-member");
    assert_eq!(crate::error::code_of(&error), ErrorCode::ProjectForbidden);
    let details = crate::error::details_of(&error).expect("details");
    assert_eq!(details["required_capability"], "workspace.exec");
    assert_eq!(details["project"], "alpha");

    catalog
        .set_role("alpha", 42, crate::project::ProjectRole::Viewer)
        .expect("set role");
    let error = authorize(&catalog, "alpha", 42, "workspace.exec").expect_err("viewer");
    let details = crate::error::details_of(&error).expect("details");
    assert_eq!(details["required_capability"], "workspace.exec");
    assert_eq!(details["role"], "viewer");

    authorize(&catalog, "alpha", 42, "daemon.health").expect("viewer read");
    authorize(&catalog, "alpha", 41, "workspace.exec").expect("admin write");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn host_wide_wipe_needs_a_default_admin() {
    let (dir, catalog) = catalog();
    require_default_admin(&catalog, Some(1000), "sandbox.wipe").expect("legacy admin");
    catalog
        .create("alpha", ProjectQuotas::default(), Some(41))
        .expect("create project");
    require_default_admin(&catalog, Some(0), "sandbox.wipe").expect("root stays admin");
    let error =
        require_default_admin(&catalog, Some(1000), "sandbox.wipe").expect_err("non-member");
    assert_eq!(
        crate::error::code_of(&error),
        crate::error::ErrorCode::ProjectForbidden
    );
    let details = crate::error::details_of(&error).expect("details");
    assert_eq!(details["scope"], "all");
    let _ = std::fs::remove_dir_all(dir);
}
