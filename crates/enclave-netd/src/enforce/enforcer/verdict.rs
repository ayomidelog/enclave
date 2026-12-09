use super::*;

/// Whether a deny with `reason` is enforced under `mode`. Monitor and
/// learn allow everything except hardcoded protections, logging the rest
/// as `would_deny`.
pub(crate) fn enforce_deny(mode: Mode, reason: Reason) -> bool {
    mode == Mode::Enforce || reason == Reason::Builtin
}

/// The record verdict for a relayed answer: `would_deny` when a soft
/// (monitor/learn) deny was overridden on the name or the chain.
pub(crate) fn soft_verdict(would_deny: bool) -> RecordVerdict {
    if would_deny {
        RecordVerdict::WouldDeny
    } else {
        RecordVerdict::Allow
    }
}
