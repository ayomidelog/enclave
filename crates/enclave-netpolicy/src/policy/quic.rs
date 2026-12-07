use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum QuicMode {
    Block,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct QuicPolicy {
    #[serde(default = "default_quic_mode")]
    pub mode: QuicMode,
}

fn default_quic_mode() -> QuicMode {
    QuicMode::Block
}

impl Default for QuicPolicy {
    fn default() -> Self {
        Self {
            mode: QuicMode::Block,
        }
    }
}
