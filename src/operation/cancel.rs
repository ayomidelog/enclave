//! Cooperative cancellation for the operation the current worker is running.

use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

thread_local! {
    static TOKEN: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
    static DETECTED: Cell<bool> = const { Cell::new(false) };
}

/// Install an operation's cancellation flag for this worker thread.
pub struct CancellationScope;

impl CancellationScope {
    pub fn enter(token: Option<Arc<AtomicBool>>) -> Self {
        TOKEN.with(|current| *current.borrow_mut() = token);
        DETECTED.with(|detected| detected.set(false));
        Self
    }
}

impl Drop for CancellationScope {
    fn drop(&mut self) {
        TOKEN.with(|current| *current.borrow_mut() = None);
        DETECTED.with(|detected| detected.set(false));
    }
}

pub fn requested() -> bool {
    TOKEN.with(|current| {
        current
            .borrow()
            .as_ref()
            .is_some_and(|token| token.load(Ordering::SeqCst))
    })
}

/// The installed flag, so a fan-out can hand its workers the same token.
pub fn token() -> Option<Arc<AtomicBool>> {
    TOKEN.with(|current| current.borrow().clone())
}

pub fn detected() -> bool {
    DETECTED.with(Cell::get)
}

/// A cancellation point: `Ok` until a cancel request has been observed.
pub fn check() -> anyhow::Result<()> {
    if requested() {
        DETECTED.with(|detected| detected.set(true));
        return Err(cancelled_error());
    }
    Ok(())
}

pub fn cancelled_error() -> anyhow::Error {
    DETECTED.with(|detected| detected.set(true));
    crate::error::coded(crate::error::ErrorCode::Cancelled, "operation cancelled")
}
