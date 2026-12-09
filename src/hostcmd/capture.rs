//! Mechanism for running one host command under a deadline with capped output.

use std::io::Read;
use std::process::Child;
use std::thread;
use std::time::{Duration, Instant};

/// How long to keep collecting output after the child has been stopped.
///
/// A reader thread ends when the last writer of the pipe closes it. Killing the
/// child closes the child's copy, so this grace only matters when a descendant
/// inherited the descriptor.
pub(super) const OUTPUT_GRACE: Duration = Duration::from_secs(2);

/// Poll interval used only when the kernel cannot provide a pidfd.
const FALLBACK_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Cancellation is checked on this cadence rather than at the command deadline.
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// How a bounded wait ended.
pub(super) enum WaitOutcome {
    Exited,
    TimedOut,
    Cancelled,
}

/// Collect up to `cap` bytes from a pipe while always draining it.
///
/// Draining matters even after the cap is reached: a child that keeps writing
/// would otherwise block on a full pipe and never exit, which would turn a
/// bounded command into an unbounded one.
pub(super) fn read_capped<R: Read>(mut reader: R, cap: usize) -> Vec<u8> {
    let mut collected = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return collected,
            Ok(read) => {
                if collected.len() < cap {
                    let remaining = cap - collected.len();
                    collected.extend_from_slice(&chunk[..read.min(remaining)]);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return collected,
        }
    }
}

/// Wait for the child to exit, returning whether it did so within `timeout`.
///
/// A pidfd makes this event driven, so a fast command is reaped as soon as the
/// kernel reports the exit instead of on the next poll tick. Kernels without
/// pidfd support fall back to polling `try_wait` inside the same budget.
pub(super) fn wait_until_deadline(child: &mut Child, timeout: Duration) -> std::io::Result<bool> {
    match wait(child, timeout, None)? {
        WaitOutcome::Exited => Ok(true),
        WaitOutcome::TimedOut | WaitOutcome::Cancelled => {
            child.try_wait().map(|status| status.is_some())
        }
    }
}

pub(super) fn wait_until_deadline_cancellable(
    child: &mut Child,
    timeout: Duration,
    cancelled: &mut dyn FnMut() -> bool,
) -> std::io::Result<WaitOutcome> {
    wait(child, timeout, Some(cancelled))
}

fn wait(
    child: &mut Child,
    timeout: Duration,
    mut cancelled: Option<&mut dyn FnMut() -> bool>,
) -> std::io::Result<WaitOutcome> {
    let deadline = Instant::now() + timeout;
    let pidfd = crate::pidfd::open_pidfd(child.id());
    let outcome = loop {
        if child.try_wait()?.is_some() {
            break WaitOutcome::Exited;
        }
        if cancelled.as_mut().is_some_and(|check| check()) {
            break WaitOutcome::Cancelled;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break WaitOutcome::TimedOut;
        }
        let slice = if cancelled.is_some() {
            remaining.min(CANCEL_POLL_INTERVAL)
        } else {
            remaining
        };
        if let Some(descriptor) = pidfd {
            poll_pidfd(descriptor, slice);
        } else {
            thread::sleep(slice.min(FALLBACK_POLL_INTERVAL));
        }
    };
    if let Some(descriptor) = pidfd {
        unsafe { libc::close(descriptor) };
    }
    Ok(outcome)
}

/// Poll a pidfd for exit, returning true when it became readable.
///
/// The deadline is absolute, so an interrupted poll resumes with whatever time is
/// left rather than a fresh copy of the whole budget. Restarting the timeout would
/// let a signal that arrives repeatedly extend the wait without bound, which is the
/// one thing this deadline exists to prevent.
fn poll_pidfd(pidfd: i32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let mut descriptor = libc::pollfd {
        fd: pidfd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        let result = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };
        if result > 0 {
            return true;
        }
        if result == 0 {
            return false;
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
    }
}
