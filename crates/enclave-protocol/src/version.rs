pub const SCHEMA_VERSION: u32 = 1;
pub const PROTOCOL_VERSION: u32 = 1;
pub const PROTOCOL_HEADER: &str = "Enclave-Protocol";
pub const CLIENT_HEADER: &str = "Enclave-Client";
pub const IDEMPOTENCY_HEADER: &str = "Idempotency-Key";
pub const PROJECT_HEADER: &str = "Enclave-Project";
pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_HEADER_BYTES: usize = 16 * 1024;
