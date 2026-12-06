use crate::capabilities::ProtocolRange;

pub const SCHEMA_VERSION: u32 = 1;
pub const PROTOCOL_VERSION: u32 = 1;
pub const PROTOCOL_MIN: u32 = 1;
pub const PROTOCOL_MAX: u32 = PROTOCOL_VERSION;
pub const PROTOCOL_HEADER: &str = "Enclave-Protocol";
pub const CLIENT_HEADER: &str = "Enclave-Client";
pub const IDEMPOTENCY_HEADER: &str = "Idempotency-Key";
pub const PROJECT_HEADER: &str = "Enclave-Project";
pub const OPERATION_HEADER: &str = "Enclave-Operation-Id";
pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_HEADER_BYTES: usize = 16 * 1024;

/// The protocol range this binary serves, for discovery and for
/// version rejections.
pub fn supported_range() -> ProtocolRange {
    ProtocolRange {
        min: PROTOCOL_MIN,
        max: PROTOCOL_MAX,
    }
}

/// Check an `Enclave-Protocol` header value. Absent means v1, the
/// only version old enough to send no header; anything present must
/// parse and land inside the supported range. Rejections carry the
/// range so callers can adapt.
pub fn check_header(value: Option<&str>) -> Result<(), ProtocolRange> {
    match value {
        None => Ok(()),
        Some(raw) => match raw.trim().parse::<u32>() {
            Ok(version) if (PROTOCOL_MIN..=PROTOCOL_MAX).contains(&version) => Ok(()),
            _ => Err(supported_range()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_header_means_v1() {
        assert!(check_header(None).is_ok());
        assert!(check_header(Some("1")).is_ok());
        assert!(check_header(Some("  1  ")).is_ok());
    }

    #[test]
    fn out_of_range_versions_carry_the_range() {
        for bad in ["0", "2", "99", "v1", "", "1.0"] {
            let range = check_header(Some(bad)).expect_err("rejects");
            assert_eq!((range.min, range.max), (PROTOCOL_MIN, PROTOCOL_MAX));
        }
    }
}
