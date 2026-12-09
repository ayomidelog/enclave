//! The operation id and actor of the request the current thread is serving.

use std::cell::RefCell;

use uuid::Uuid;

thread_local! {
    static CURRENT_OPERATION: RefCell<Option<String>> = const { RefCell::new(None) };
    static CURRENT_ACTOR: RefCell<Option<u32>> = const { RefCell::new(None) };
    static CURRENT_PEER: RefCell<Option<(u32, i32)>> = const { RefCell::new(None) };
    static CURRENT_CONNECTION: RefCell<Option<u64>> = const { RefCell::new(None) };
    static CURRENT_SANDBOX: RefCell<Option<String>> = const { RefCell::new(None) };
    static CURRENT_WORKSPACE: RefCell<Option<String>> = const { RefCell::new(None) };
    static CURRENT_AUDIT_DETAILS: RefCell<Option<serde_json::Value>> =
        const { RefCell::new(None) };
}

pub fn set_current(id: Option<String>) {
    match &id {
        Some(id) => super::ensure_tracked(id),
        None => {
            let previous = CURRENT_OPERATION.with(|current| current.borrow().clone());
            if let Some(previous) = previous {
                super::untrack_progress(&previous);
            }
            CURRENT_PEER.with(|peer| *peer.borrow_mut() = None);
            CURRENT_CONNECTION.with(|connection| *connection.borrow_mut() = None);
            CURRENT_AUDIT_DETAILS.with(|details| *details.borrow_mut() = None);
        }
    }
    CURRENT_OPERATION.with(|current| *current.borrow_mut() = id);
}

pub fn current() -> Option<String> {
    CURRENT_OPERATION.with(|current| current.borrow().clone())
}

pub fn set_actor(uid: Option<u32>) {
    CURRENT_ACTOR.with(|current| *current.borrow_mut() = uid);
}

pub fn actor() -> Option<u32> {
    CURRENT_ACTOR.with(|current| *current.borrow())
}

/// The peer's gid and pid alongside the actor uid, when the transport
/// resolved credentials for this request.
pub fn set_peer(peer: Option<(u32, i32)>) {
    CURRENT_PEER.with(|current| *current.borrow_mut() = peer);
}

pub fn peer() -> Option<(u32, i32)> {
    CURRENT_PEER.with(|current| *current.borrow())
}

/// The daemon-assigned id of the connection that started this request.
pub fn set_connection(connection: Option<u64>) {
    CURRENT_CONNECTION.with(|current| *current.borrow_mut() = connection);
}

pub fn connection() -> Option<u64> {
    CURRENT_CONNECTION.with(|current| *current.borrow())
}

pub fn set_sandbox(id: Option<String>) {
    CURRENT_SANDBOX.with(|current| *current.borrow_mut() = id);
}

pub fn sandbox() -> Option<String> {
    CURRENT_SANDBOX.with(|current| current.borrow().clone())
}

pub fn set_workspace(id: Option<String>) {
    CURRENT_WORKSPACE.with(|current| *current.borrow_mut() = id);
}

pub fn workspace() -> Option<String> {
    CURRENT_WORKSPACE.with(|current| current.borrow().clone())
}

/// Structured details the handler attaches to this request's audit entry.
///
/// Consumed once by the audit write so a pooled thread never leaks one
/// request's details into the next.
pub fn set_audit_details(details: serde_json::Value) {
    CURRENT_AUDIT_DETAILS.with(|current| *current.borrow_mut() = Some(details));
}

pub fn take_audit_details() -> Option<serde_json::Value> {
    CURRENT_AUDIT_DETAILS.with(|current| current.borrow_mut().take())
}

pub fn new_id() -> String {
    Uuid::new_v4().to_string()
}

pub fn is_valid_id(id: &str) -> bool {
    Uuid::parse_str(id).is_ok()
}
