//! The operation id and actor of the request the current thread is serving.

use std::cell::RefCell;

use uuid::Uuid;

thread_local! {
    static CURRENT_OPERATION: RefCell<Option<String>> = const { RefCell::new(None) };
    static CURRENT_ACTOR: RefCell<Option<u32>> = const { RefCell::new(None) };
    static CURRENT_SANDBOX: RefCell<Option<String>> = const { RefCell::new(None) };
    static CURRENT_WORKSPACE: RefCell<Option<String>> = const { RefCell::new(None) };
}

pub fn set_current(id: Option<String>) {
    match &id {
        Some(id) => super::ensure_tracked(id),
        None => {
            let previous = CURRENT_OPERATION.with(|current| current.borrow().clone());
            if let Some(previous) = previous {
                super::untrack_progress(&previous);
            }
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

pub fn new_id() -> String {
    Uuid::new_v4().to_string()
}

pub fn is_valid_id(id: &str) -> bool {
    Uuid::parse_str(id).is_ok()
}
