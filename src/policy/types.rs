use serde::{Deserialize, Serialize};

pub const POLICY_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub version: u32,
    #[serde(default = "default_allow_true")]
    pub default_allow: bool,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    /// Sandbox ids or names this rule applies to. Empty means every sandbox,
    /// including requests that name none.
    #[serde(default)]
    pub sandboxes: Vec<String>,
    /// Workspaces this rule applies to, as `sandbox/workspace` pairs or bare
    /// workspace ids/names matching any sandbox. Empty means every workspace.
    #[serde(default)]
    pub workspaces: Vec<String>,
}

fn default_allow_true() -> bool {
    true
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: POLICY_VERSION,
            default_allow: true,
            rules: Vec::new(),
        }
    }
}
