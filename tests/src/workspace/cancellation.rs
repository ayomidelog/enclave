use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use crate::error::ErrorCode;
use crate::operation::CancellationScope;

fn assert_cancelled(result: anyhow::Result<()>) {
    let error = result.expect_err("a cancelled scope must stop the operation");
    assert_eq!(
        crate::error::code_of(&error),
        ErrorCode::Cancelled,
        "{error:#}"
    );
}

#[test]
fn definition_and_artifact_operations_stop_before_touching_state() {
    let state = Path::new("/tmp/enclave-cancelled-checkpoints");
    let token = Arc::new(AtomicBool::new(true));
    let _scope = CancellationScope::enter(Some(token));

    assert_cancelled(
        crate::workspace::create_workspace_snapshot(state, "sandbox", "workspace", Some("snap"))
            .map(|_| ()),
    );
    assert_cancelled(
        crate::workspace::restore_workspace_snapshot(state, "sandbox", "workspace", "snap")
            .map(|_| ()),
    );
    assert_cancelled(
        crate::workspace::clone_workspace(
            state,
            "sandbox",
            "workspace",
            "clone",
            crate::workspace::CloneOptions::default(),
        )
        .map(|_| ()),
    );
    assert_cancelled(
        crate::workspace::build_template(
            state,
            "sandbox",
            "workspace",
            "name",
            "1",
            crate::workspace::TemplateScope::Project,
        )
        .map(|_| ()),
    );
    assert_cancelled(
        crate::workspace::instantiate_template(state, "sandbox", "name", "1", "workspace", None)
            .map(|_| ()),
    );
    assert_cancelled(crate::workspace::remove_template(
        state,
        "name",
        "1",
        crate::workspace::TemplateScope::Project,
    ));
    assert_cancelled(
        crate::workspace::update_workspace_definition(
            state,
            "sandbox",
            "workspace",
            crate::workspace::WorkspaceDefinitionUpdate::default(),
        )
        .map(|_| ()),
    );
    assert_cancelled(
        crate::workspace::resize_workspace_memory(state, "sandbox", "workspace", Some(1))
            .map(|_| ()),
    );
    assert_cancelled(crate::workspace::set_workspace_network_policy(
        state,
        "sandbox",
        "workspace",
        &crate::workspace::WorkspaceNetworkPolicy::default(),
    ));
    assert_cancelled(
        crate::sandbox::update_sandbox_limits(
            state,
            "sandbox",
            &crate::sandbox::SandboxLimitsUpdate::default(),
        )
        .map(|_| ()),
    );
}
