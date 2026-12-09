use enclave_protocol::http::HttpResponse;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::Value;

use super::super::services::DaemonServices;
use super::super::DaemonConfig;
use super::audit::audit_denial;
use super::error;
use super::response::failure;
use super::routes::Route;

pub(super) struct AuthContext<'a> {
    pub(super) route: &'a Route,
    pub(super) body: &'a Value,
    pub(super) config: &'a DaemonConfig,
    pub(super) services: &'a DaemonServices,
    pub(super) operation_id: &'a str,
    pub(super) project: &'a str,
    pub(super) peer_uid: u32,
    pub(super) client: Option<&'a str>,
}

pub(super) fn authorize(auth: &AuthContext<'_>) -> Result<u32, HttpResponse> {
    let AuthContext {
        route,
        body,
        config,
        services,
        operation_id,
        project,
        peer_uid,
        client,
    } = *auth;
    if !services.rate_limiter.allow(peer_uid, project) {
        return Err(failure(
            operation_id.to_string(),
            ApiError::new(
                ErrorCode::RateLimited,
                format!("request rate exceeded for uid {peer_uid} in project {project}"),
            )
            .with_retry_after_ms(1_000),
        ));
    }
    if project != crate::project::DEFAULT_PROJECT && matches!(route, Route::Metrics) {
        let api = ApiError::new(
            ErrorCode::ProjectForbidden,
            "this host-wide endpoint is only available in the default project",
        )
        .with_details(serde_json::json!({
            "required_capability": route.policy_action(),
            "required_project": crate::project::DEFAULT_PROJECT,
        }));
        audit_denial(
            services,
            peer_uid,
            route,
            body,
            operation_id,
            client,
            api.code,
        );
        return Err(failure(operation_id.to_string(), api));
    }
    if let Err(error) = super::super::project_scope::authorize(
        &services.projects,
        project,
        peer_uid,
        route.policy_action(),
    ) {
        let api = error::from_internal(
            &error,
            &error::Context {
                target: route.target(),
                sandbox: route.sandbox(),
                workspace: route.workspace(),
                action: route.policy_action(),
            },
        );
        audit_denial(
            services,
            peer_uid,
            route,
            body,
            operation_id,
            client,
            api.code,
        );
        return Err(failure(operation_id.to_string(), api));
    }
    if let Err(error) = super::super::project_scope::check_request(&services.projects, project) {
        let mut api = error::from_internal(
            &error,
            &error::Context {
                target: route.target(),
                sandbox: route.sandbox(),
                workspace: route.workspace(),
                action: route.policy_action(),
            },
        );
        if api.code == ErrorCode::RateLimited {
            api = api.with_retry_after_ms(60_000);
        }
        return Err(failure(operation_id.to_string(), api));
    }
    if let Err(error) = crate::policy::authorize_scoped(
        &config.state_dir,
        peer_uid,
        route.policy_action(),
        route.sandbox(),
        route.workspace(),
    ) {
        let api = ApiError::new(ErrorCode::PolicyDenied, error.to_string()).with_details(
            serde_json::json!({ "required_capability": route.policy_action(), "uid": peer_uid }),
        );
        audit_denial(
            services,
            peer_uid,
            route,
            body,
            operation_id,
            client,
            api.code,
        );
        return Err(failure(operation_id.to_string(), api));
    }
    // Ensure converges the caller's project: a name owned elsewhere means
    // absent here, not forbidden, so the boundary check below must not run
    // for it. Every other sandbox-bearing route resolves through it.
    let skip_resource_check = matches!(route, Route::EnsureSandbox(_));
    if let Some(sandbox) = route.sandbox() {
        if !skip_resource_check {
            if let Err(error) = super::super::project_scope::ensure_resource(
                &config.state_dir,
                &serde_json::json!({ "sandbox": sandbox }),
            ) {
                let api = error::from_internal(
                    &error,
                    &error::Context {
                        target: route.target(),
                        sandbox: Some(sandbox),
                        workspace: route.workspace(),
                        action: route.policy_action(),
                    },
                );
                audit_denial(
                    services,
                    peer_uid,
                    route,
                    body,
                    operation_id,
                    client,
                    api.code,
                );
                return Err(failure(operation_id.to_string(), api));
            }
        }
    }
    Ok(peer_uid)
}
