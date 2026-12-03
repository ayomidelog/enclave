//! The per-workspace lifecycle operations: start, stop, destroy, status, stats.
//!
//! They share a parameter shape, so they share one entry point and are selected
//! by name. The daemon owns host resources that the workspace layer cannot see,
//! so the port publisher is folded into each outcome here.

use super::*;

pub(in crate::daemon::dispatch) fn dispatch_workspace_target(
    params: &Value,
    config: &DaemonConfig,
    operation: &str,
    port_publisher: &Arc<PortPublisher>,
    services: &crate::daemon::services::DaemonServices,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace_selector = require_param_str(params, &["workspace", "workspace_id", "name"])?;

    match operation {
        "start" => {
            let previous_state =
                workspace_state_before(&config.state_dir, sandbox, workspace_selector);
            if let Ok(metadata) =
                workspace::workspace_metadata(&config.state_dir, sandbox, workspace_selector)
            {
                crate::plugin::lifecycle::pre(
                    &config.state_dir,
                    "pre_start",
                    &crate::plugin::lifecycle::Target::for_workspace(sandbox, &metadata),
                    json!({}),
                )?;
            }
            let metadata = workspace::start_workspace_with_security(
                &config.state_dir,
                sandbox,
                workspace_selector,
                config.workspace_apparmor_profile.as_deref(),
                config.workspace_selinux_label.as_deref(),
            )?;
            workspace::touch_activity(
                &config.state_dir,
                &metadata.sandbox_id,
                &metadata.id,
                workspace::ActivityKind::Request,
            )?;
            let metadata =
                ensure_workspace_ports_started(&config.state_dir, &metadata, port_publisher)?;
            crate::plugin::lifecycle::post(
                &config.state_dir,
                "post_start",
                &crate::plugin::lifecycle::Target::for_workspace(sandbox, &metadata),
                json!({ "state": "running" }),
            );
            Ok(with_transition(
                serde_json::to_value(metadata)?,
                previous_state,
                WorkspaceStatus::Running.as_str(),
            ))
        }
        "stop" => {
            let previous_state =
                workspace_state_before(&config.state_dir, sandbox, workspace_selector);
            let before =
                workspace::workspace_metadata(&config.state_dir, sandbox, workspace_selector)?;
            crate::plugin::lifecycle::pre(
                &config.state_dir,
                "pre_stop",
                &crate::plugin::lifecycle::Target::for_workspace(sandbox, &before),
                json!({}),
            )?;
            let (metadata, certificate) = match workspace::stop_workspace_with_certificate(
                &config.state_dir,
                sandbox,
                workspace_selector,
            ) {
                Ok(done) => done,
                Err(error) => {
                    report_cleanup_failure(
                        config,
                        services,
                        sandbox,
                        workspace_selector,
                        "workspace.stop",
                        &error,
                    );
                    return Err(error);
                }
            };
            if let Err(error) = workspace::jobs::cancel_running_for_workspace(
                &config.state_dir,
                &metadata.sandbox_id,
                &metadata.id,
                "workspace stopped",
            ) {
                tracing::warn!(
                    workspace = %metadata.id,
                    "failed to mark stopped workspace jobs as cancelled: {error:#}"
                );
            }
            services
                .activity
                .prune_terminal_jobs(&metadata.sandbox_id, &metadata.id);
            port_publisher.clear_workspace_ports(&metadata.sandbox_id, &metadata.id);
            // The port publisher lives in the daemon, so its release is verified
            // here and folded into the workspace cleanup certificate.
            let released =
                !port_publisher.has_active_workspace_ports(&metadata.sandbox_id, &metadata.id);
            let certificate = certificate.with_ports_released(released);
            if !certificate.is_complete() {
                services.events.publish(
                    enclave_protocol::EventType::CleanupIncomplete,
                    Some(metadata.sandbox_id.clone()),
                    Some(metadata.id.clone()),
                    None,
                    json!({
                        "phase": "workspace.stop",
                        "error": certificate.failure_summary(),
                    }),
                );
                crate::workspace::record_incomplete(
                    &config.state_dir,
                    &metadata.sandbox_id,
                    &metadata.id,
                    "workspace.stop",
                    &certificate.failure_summary(),
                );
                bail!(
                    "workspace '{}' stop left resources behind: {}",
                    metadata.id,
                    certificate.failure_summary()
                );
            }
            crate::plugin::lifecycle::post(
                &config.state_dir,
                "post_stop",
                &crate::plugin::lifecycle::Target::for_workspace(sandbox, &metadata),
                json!({ "state": "stopped" }),
            );
            Ok(with_transition(
                json!({ "workspace": metadata, "certificate": certificate }),
                previous_state,
                WorkspaceStatus::Stopped.as_str(),
            ))
        }
        "pause" => {
            let previous_state =
                workspace_state_before(&config.state_dir, sandbox, workspace_selector);
            let metadata =
                workspace::pause_workspace(&config.state_dir, sandbox, workspace_selector)?;
            port_publisher.clear_workspace_ports(&metadata.sandbox_id, &metadata.id);
            if port_publisher.has_active_workspace_ports(&metadata.sandbox_id, &metadata.id) {
                bail!(
                    "workspace '{}' is paused but its published ports are still active",
                    metadata.name
                );
            }
            Ok(with_transition(
                serde_json::to_value(metadata)?,
                previous_state,
                WorkspaceStatus::Paused.as_str(),
            ))
        }
        "resume" => {
            let previous_state =
                workspace_state_before(&config.state_dir, sandbox, workspace_selector);
            let metadata =
                workspace::resume_workspace(&config.state_dir, sandbox, workspace_selector)?;
            let metadata =
                ensure_workspace_ports_started(&config.state_dir, &metadata, port_publisher)?;
            workspace::touch_activity(
                &config.state_dir,
                &metadata.sandbox_id,
                &metadata.id,
                workspace::ActivityKind::Request,
            )?;
            Ok(with_transition(
                serde_json::to_value(metadata)?,
                previous_state,
                WorkspaceStatus::Running.as_str(),
            ))
        }
        "destroy" => {
            let metadata_before =
                workspace::workspace_metadata(&config.state_dir, sandbox, workspace_selector)?;
            let previous_state = metadata_before.status.as_str();
            let mode = parse_cleanup_mode(params)?;
            if metadata_before.snapshot_policy.before_destroy {
                let snapshot_name = format!(
                    "auto-pre-destroy-{}",
                    chrono::Utc::now().format("%Y%m%d%H%M%S")
                );
                if let Err(error) = workspace::create_workspace_snapshot_with_options(
                    &config.state_dir,
                    sandbox,
                    workspace_selector,
                    Some(&snapshot_name),
                    workspace::SnapshotOptions {
                        labels: {
                            let mut labels = std::collections::BTreeMap::new();
                            labels.insert("auto".to_string(), "pre-destroy".to_string());
                            labels
                        },
                        ..workspace::SnapshotOptions::default()
                    },
                ) {
                    tracing::warn!(
                        workspace = %metadata_before.id,
                        "automatic pre-destroy snapshot failed: {error:#}"
                    );
                }
            }
            crate::plugin::lifecycle::pre(
                &config.state_dir,
                "pre_destroy",
                &crate::plugin::lifecycle::Target::for_workspace(sandbox, &metadata_before),
                json!({}),
            )?;
            let report = match workspace::destroy_workspace_with_mode(
                &config.state_dir,
                sandbox,
                workspace_selector,
                mode,
            ) {
                Ok(report) => report,
                Err(error) => {
                    report_cleanup_failure(
                        config,
                        services,
                        sandbox,
                        workspace_selector,
                        "workspace.destroy",
                        &error,
                    );
                    return Err(error);
                }
            };
            port_publisher.clear_workspace_ports(&metadata_before.sandbox_id, &metadata_before.id);
            // The port publisher lives in the daemon, so its release is verified
            // here and folded into the destroy certificate, exactly as the stop
            // path does.
            let released = !port_publisher
                .has_active_workspace_ports(&metadata_before.sandbox_id, &metadata_before.id);
            let certificate = report.certificate.with_ports_released(released);
            // The registry record is already removed by this point, so a listener
            // that would not close cannot be turned back into a failure without
            // misreporting what happened. It is reported instead: the certificate
            // names it and the CLI points the operator at doctor repair.
            if !certificate.is_complete() {
                services.events.publish(
                    enclave_protocol::EventType::CleanupIncomplete,
                    Some(metadata_before.sandbox_id.clone()),
                    Some(metadata_before.id.clone()),
                    None,
                    json!({
                        "phase": "workspace.destroy",
                        "error": certificate.failure_summary(),
                    }),
                );
                crate::workspace::record_incomplete(
                    &config.state_dir,
                    &metadata_before.sandbox_id,
                    &metadata_before.id,
                    "workspace.destroy",
                    &certificate.failure_summary(),
                );
                tracing::warn!(
                    "workspace '{}' destroy left resources behind: {}",
                    report.workspace_id,
                    certificate.failure_summary()
                );
            }
            crate::plugin::lifecycle::post(
                &config.state_dir,
                "post_destroy",
                &crate::plugin::lifecycle::Target::for_workspace(sandbox, &metadata_before),
                json!({ "mode": report.mode.as_str() }),
            );
            Ok(with_transition(
                json!({
                    "workspace_id": report.workspace_id,
                    "mode": report.mode,
                    "retained": report.retained,
                    "certificate": certificate,
                    "sandbox": sandbox,
                }),
                previous_state,
                ABSENT,
            ))
        }
        "status" => {
            let metadata =
                workspace::workspace_metadata(&config.state_dir, sandbox, workspace_selector)?;
            let report = workspace::workspace_status(
                &config.state_dir,
                sandbox,
                workspace_selector,
                &port_publisher.workspace_statuses(&metadata.sandbox_id, &metadata.id),
            )?;
            Ok(serde_json::to_value(report)?)
        }
        "stats" => {
            let report = workspace::workspace_stats(
                &config.state_dir,
                sandbox,
                workspace_selector,
                &services.activity,
                services.policy.idle_stop_after_secs,
            )?;
            Ok(serde_json::to_value(report)?)
        }
        "remove" => {
            let metadata_before =
                workspace::workspace_metadata(&config.state_dir, sandbox, workspace_selector)?;
            let previous_state = metadata_before.status.as_str();
            workspace::remove_workspace(&config.state_dir, sandbox, workspace_selector)?;
            port_publisher.clear_workspace_ports(&metadata_before.sandbox_id, &metadata_before.id);
            Ok(with_transition(
                json!({
                    "removed": workspace_selector,
                    "sandbox": sandbox,
                }),
                previous_state,
                ABSENT,
            ))
        }
        "runtime" => {
            let result =
                workspace::workspace_runtime_info(&config.state_dir, sandbox, workspace_selector)?;
            let _ = services;
            Ok(serde_json::to_value(result)?)
        }
        "snapshot_list" => {
            let result = workspace::list_workspace_snapshots(
                &config.state_dir,
                sandbox,
                workspace_selector,
            )?;
            Ok(serde_json::to_value(result)?)
        }
        _ => bail!("unknown workspace target operation '{}'", operation),
    }
}

fn report_cleanup_failure(
    config: &crate::daemon::DaemonConfig,
    services: &crate::daemon::services::DaemonServices,
    sandbox: &str,
    workspace: &str,
    phase: &str,
    error: &anyhow::Error,
) {
    if crate::error::code_of(error) != crate::error::ErrorCode::CleanupIncomplete {
        return;
    }
    let detail = format!("{error:#}");
    services.events.publish(
        enclave_protocol::EventType::CleanupIncomplete,
        Some(sandbox.to_string()),
        Some(workspace.to_string()),
        None,
        json!({
            "phase": phase,
            "error": detail,
        }),
    );
    crate::workspace::record_incomplete(&config.state_dir, sandbox, workspace, phase, &detail);
}
