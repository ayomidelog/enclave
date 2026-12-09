use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    DaemonStateChanged,
    SandboxStateChanged,
    WorkspaceStateChanged,
    OperationStarted,
    OperationPhase,
    OperationFinished,
    WorkspaceIdleStop,
    WorkspaceRetentionDestroy,
    ResourceLimitHit,
    PortPublished,
    PortClosed,
    CleanupIncomplete,
    NetworkDenied,
    NetworkPolicyApplied,
    NetworkPolicyApplyFailed,
    NetworkModeChanged,
    NetworkSetCapacityHigh,
    NetworkFlowsRevoked,
    NetworkListUpdated,
    NetworkListUpdateFailed,
    NetworkListShrinkHeld,
    NetworkEnforcerUnhealthy,
    NetworkEnforcerRecovered,
    NetworkCaRotated,
    NetworkRuleExpired,
    StreamGap,
    LeaseAcquired,
    LeaseReleased,
    LeaseExpired,
    StartupRepair,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Event {
    pub seq: u64,
    #[serde(rename = "type")]
    pub event_type: EventType,
    pub at: String,
    pub project: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    pub data: Value,
}
