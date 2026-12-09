use super::*;

pub fn start_sandbox(state_dir: &Path, selector: &str) -> Result<SandboxMetadata> {
    let _timer = crate::perf::Timer::new("sandbox.start");
    let mut journal =
        crate::operation::Journal::begin(state_dir, "sandbox.start", selector.to_string())?;
    if let Err(error) = journal.check_cancelled() {
        let _ = journal.fail(format!("{error:#}"));
        return Err(error);
    }
    journal.phase("mark_starting")?;
    // Record the in-flight transition durably: a crash between mounting the
    // rootfs and committing `running` then leaves evidence that the next
    // daemon start can roll back, instead of a stopped-looking sandbox with a
    // mounted rootfs.
    let sandbox_id = {
        let _timer = crate::perf::Timer::new("sandbox.start.mark_starting");
        with_registry_mut(state_dir, |registry| {
            let sandbox_id = resolve_sandbox_id(registry, selector)?;
            let entry = registry
                .sandboxes
                .get_mut(&sandbox_id)
                .ok_or_else(|| anyhow!("sandbox '{}' not found", selector))?;
            if entry.metadata.status.is_transitional() {
                bail!(
                    "sandbox '{}' is {:?}; wait for the current operation to finish",
                    entry.metadata.id,
                    entry.metadata.status
                );
            }
            entry.metadata.status = SandboxStatus::Starting;
            // BestEffort: the durable evidence is this mutation's registry
            // save; sandbox.json is rewritten Required at the commit below.
            persist_sandbox_metadata_with(&entry.metadata, crate::fsutil::Durability::BestEffort)?;
            Ok(sandbox_id)
        })?
    };
    journal.phase("mount_rootfs")?;
    let metadata = {
        let _timer = crate::perf::Timer::new("sandbox.start.mount_commit");
        // Mount outside the registry lock (it can take tens of ms under
        // load and stalled every other lifecycle op): snapshot the record,
        // layout+mount unlocked, then commit Running under the lock with
        // an identity recheck. The durable Starting mark above is what
        // makes the unlocked window crash-safe.
        let snapshot = with_registry(state_dir, |registry| {
            let entry = registry
                .sandboxes
                .get(&sandbox_id)
                .ok_or_else(|| anyhow!("sandbox '{}' not found", selector))?;
            Ok(entry.metadata.clone())
        });
        let mounted = snapshot.and_then(|mut metadata| {
            normalize_sandbox_metadata(&mut metadata);
            ensure_sandbox_layout(&metadata)?;
            mounts::ensure_rootfs_mounted(&metadata)?;
            Ok(metadata)
        });
        let committed = mounted.and_then(|_| {
            with_registry_mut(state_dir, |registry| {
                let entry = registry
                    .sandboxes
                    .get_mut(&sandbox_id)
                    .ok_or_else(|| anyhow!("sandbox '{}' not found", selector))?;
                if entry.metadata.status != SandboxStatus::Starting {
                    bail!(
                        "sandbox '{}' changed state while starting (now {:?})",
                        entry.metadata.id,
                        entry.metadata.status
                    );
                }
                normalize_sandbox_metadata(&mut entry.metadata);
                entry.metadata.status = SandboxStatus::Running;
                persist_sandbox_metadata(&entry.metadata)?;
                Ok(entry.metadata.clone())
            })
        });
        match committed {
            Ok(metadata) => metadata,
            Err(error) => {
                rollback_failed_start(state_dir, &sandbox_id);
                let _ = journal.fail(format!("{error:#}"));
                return Err(error);
            }
        }
    };
    journal.phase("sync_runtime_limits")?;
    {
        let _timer = crate::perf::Timer::new("sandbox.start.sync_limits");
        if let Err(error) = crate::workspace::sync_sandbox_runtime_limits(state_dir, &metadata.id) {
            // Running was already committed above: leaving it Running with
            // stale limits while reporting failure would strand the sandbox
            // in exactly the state the rollback above exists to undo.
            rollback_failed_start(state_dir, &sandbox_id);
            let _ = journal.fail(format!("{error:#}"));
            return Err(error);
        }
    }
    {
        let _timer = crate::perf::Timer::new("sandbox.start.journal_succeed");
        journal.succeed()?;
    }
    Ok(metadata)
}

/// Undo a sandbox start that did not reach `running`.
///
/// The rootfs bind mount may already exist, so it is unmounted before the
/// status is rolled back to `stopped`. Failures are logged rather than
/// propagated: the caller is already returning the original start error, and
/// the next daemon start reconciles any state left behind.
fn rollback_failed_start(state_dir: &Path, sandbox_id: &str) {
    let result = with_registry_mut(state_dir, |registry| {
        let entry = registry
            .sandboxes
            .get_mut(sandbox_id)
            .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_id))?;
        if let Err(error) = mounts::ensure_rootfs_unmounted(&entry.metadata) {
            tracing::warn!(
                "sandbox '{}': failed to unmount rootfs after failed start: {error:#}",
                sandbox_id
            );
        }
        entry.metadata.status = SandboxStatus::Stopped;
        persist_sandbox_metadata(&entry.metadata)
    });
    if let Err(error) = result {
        tracing::warn!(
            "sandbox '{}': failed to roll back status after failed start: {error:#}",
            sandbox_id
        );
    }
}
