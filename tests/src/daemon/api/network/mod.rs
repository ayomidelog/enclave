use super::*;

use enclave_netd::record::{DecisionRecord, RecordVerdict};
use enclave_netpolicy::rule::Protocol;

const POLICY: &str = r#"{
  "layers": {
    "workspace": {
      "default": "deny",
      "rules": [
        {"id": "npm", "action": "allow", "domains": ["registry.npmjs.org"], "ports": [443]}
      ]
    }
  },
  "mode": "enforce",
  "enforcement": "sni"
}"#;

mod ca;
mod explain;
mod learn;
mod lists;
mod reads;
mod support;
mod validate;

pub(super) use support::{learn_fixture, log_fixture, log_query, policy_value, wrapped_policy};
