//! The daemon-side workspace request handlers.
//!
//! The requests are grouped by what they act on: creating a workspace, driving one
//! through its lifecycle, changing its definition, moving data in and out, and
//! wiping every workspace on the host.

use super::*;
use crate::workspace::WorkspaceStatus;

mod batch;
mod clone;
mod create;
mod definition;
mod lifecycle;
mod transfer;
mod wipe;

pub(super) use batch::dispatch_workspace_start_many;
#[cfg(test)]
pub(super) use batch::existing_workspace_update;
pub(super) use clone::dispatch_workspace_clone;
pub(super) use create::dispatch_workspace_create;
pub(super) use definition::{
    dispatch_workspace_list, dispatch_workspace_resize, dispatch_workspace_update,
};
pub(super) use lifecycle::dispatch_workspace_target;
pub(super) use transfer::{
    dispatch_workspace_command_begin, dispatch_workspace_command_end, dispatch_workspace_cp,
    dispatch_workspace_exec, dispatch_workspace_exec_cancel, dispatch_workspace_jobs_list,
    dispatch_workspace_logs,
};
pub(super) use wipe::dispatch_workspace_wipe;
