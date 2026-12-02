//! The operation journal: one durable record per lifecycle operation.
//!
//! A registry record says what exists. It cannot say what is happening, because a
//! lifecycle operation changes host state over tens or hundreds of milliseconds and
//! a crash in the middle leaves the two disagreeing. The journal is the third
//! record that closes that gap: an operation writes a record before it touches the
//! host and updates it as it goes, so a reader can tell what the daemon was doing
//! and whether it finished.
//!
//! The modules are split by what they hold. `record` is the shape of one operation
//! and the transitions it goes through. `journal` is the type a lifecycle operation
//! uses to write its own record. `store` is the directory: reading records back,
//! closing the ones a dead daemon left open, and keeping the directory bounded.
//! `current` is the operation id of the request the calling thread is serving, which
//! is what lets the CLI, the logs, and the journal name the same operation without
//! threading an id through every signature.

use std::cell::RefCell;
use std::rc::Rc;

mod cancel;
mod current;
mod journal;
mod record;
mod store;

pub use cancel::{
    cancelled_error, check as check_cancelled, detected as cancellation_detected,
    requested as cancellation_requested, CancellationScope,
};
pub use current::{
    actor, current, is_valid_id, new_id, sandbox, set_actor, set_current, set_sandbox,
    set_workspace, workspace,
};
pub use journal::Journal;
pub use record::{OperationRecord, OperationStatus, RecordedPhase};
#[cfg(test)]
pub(crate) use store::JOURNAL_TERMINAL_LIMIT;
pub use store::{
    cancel_record, close_unfinished_records, finish_record, latest, latest_for, list, load,
    mark_cancelling, prune_terminal_records, queue_record, record_outcome,
};

pub(crate) type PhaseObserver = Rc<dyn Fn(&str)>;

thread_local! {
    static PHASE_OBSERVER: RefCell<Option<PhaseObserver>> = const { RefCell::new(None) };
}

pub(crate) fn with_phase_observer<T>(
    observer: Option<PhaseObserver>,
    operation: impl FnOnce() -> T,
) -> T {
    struct Restore(Option<PhaseObserver>);
    impl Drop for Restore {
        fn drop(&mut self) {
            PHASE_OBSERVER.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let previous = PHASE_OBSERVER.with(|slot| slot.replace(observer));
    let _restore = Restore(previous);
    operation()
}

pub(crate) fn observe_phase(phase: &str) {
    let observer = PHASE_OBSERVER.with(|slot| slot.borrow().clone());
    if let Some(observer) = observer {
        observer(phase);
    }
}

#[cfg(test)]
#[path = "../../tests/src/operation/mod.rs"]
mod tests;
