//! Writing one operation's record as its phases progress.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::fsutil::Durability;

use super::record::{record_for, OperationRecord};

pub struct Journal {
    root: PathBuf,
    record: OperationRecord,
    phase_started: std::time::Instant,
}

impl Journal {
    pub fn begin(
        state_dir: &Path,
        kind: impl Into<String>,
        target: impl Into<String>,
    ) -> Result<Self> {
        let id = super::current();
        Self::begin_for(state_dir, kind, target, id.as_deref())
    }

    pub fn begin_for(
        state_dir: &Path,
        kind: impl Into<String>,
        target: impl Into<String>,
        id: Option<&str>,
    ) -> Result<Self> {
        let root = crate::project::operations_dir(state_dir, &crate::project::current());
        fs::create_dir_all(&root)
            .with_context(|| format!("failed to create operation journal {}", root.display()))?;
        // One durable write, not two: the record and its starting phase are the
        // same statement, and writing them separately cost an extra fsync of the
        // file and the directory on every operation.
        let mut record = record_for(kind, target);
        if let Some(id) = id {
            record.id = id.to_string();
        }
        record.begin("starting");
        let journal = Self {
            root,
            record,
            phase_started: std::time::Instant::now(),
        };
        journal.persist(Durability::Required)?;
        crate::operation::observe_phase("starting");
        crate::operation::track_progress(&journal.record.id, "starting");
        Ok(journal)
    }

    pub fn id(&self) -> &str {
        &self.record.id
    }

    pub fn record(&self) -> &OperationRecord {
        &self.record
    }

    pub fn check_cancelled(&self) -> Result<()> {
        crate::operation::check_cancelled()
    }

    pub fn phase(&mut self, phase: impl Into<String>) -> Result<()> {
        let phase = phase.into();
        self.close_phase();
        self.record.phase(phase.clone());
        // A phase is a progress note, not a recovery input: what recovery needs
        // is the record's existence and its terminal status, and the registry
        // holds the transitional state that drives rollback. Writing it without
        // fsync keeps the newest note best effort, so a power loss can only lose
        // the detail of how far the operation had got, never a durable claim.
        self.persist(Durability::BestEffort)?;
        crate::operation::observe_phase(&phase);
        crate::operation::track_progress(&self.record.id, &phase);
        Ok(())
    }

    pub fn succeed(mut self) -> Result<OperationRecord> {
        if crate::operation::cancellation_detected() {
            self.close_phase();
            self.record.cancel("operation cancelled");
            self.persist(Durability::Required)?;
            return Err(crate::operation::cancelled_error());
        }
        self.close_phase();
        self.record.succeed();
        self.persist(Durability::Required)?;
        Ok(self.record)
    }

    pub fn fail(mut self, error: impl Into<String>) -> Result<OperationRecord> {
        self.close_phase();
        if crate::operation::cancellation_detected() {
            self.record.phases.push(super::record::RecordedPhase {
                name: "cancelling".to_string(),
                ms: 0,
            });
            self.record.cancel(error);
        } else {
            self.record.fail(error);
        }
        self.persist(Durability::Required)?;
        Ok(self.record)
    }

    fn close_phase(&mut self) {
        let elapsed = self.phase_started.elapsed().as_millis() as u64;
        self.record.phases.push(super::record::RecordedPhase {
            name: self.record.phase.clone(),
            ms: elapsed,
        });
        self.phase_started = std::time::Instant::now();
    }

    fn persist(&self, durability: Durability) -> Result<()> {
        persist_record(&self.root, &self.record, durability)
    }
}

pub(super) fn persist_record(
    root: &Path,
    record: &OperationRecord,
    durability: Durability,
) -> Result<()> {
    let path = root.join(format!("{}.json", record.id));
    let data = serde_json::to_vec_pretty(record)?;
    crate::fsutil::write_file_atomic_with(&path, &data, 0o600, durability)
        .with_context(|| format!("failed to persist operation journal {}", path.display()))
}
