use super::*;

fn explicit_target(method: &str, target: &str, host: Option<&str>) -> Option<(String, u16, bool)> {
    parse_explicit_target(method, target, host)
        .map(|parsed| (parsed.host, parsed.port, parsed.connect))
}

#[test]
fn explicit_targets_parse_connect_absolute_and_origin_forms() {
    // CONNECT takes authority-form with a required port.
    assert_eq!(
        explicit_target("CONNECT", "example.com:443", Some("example.com")),
        Some(("example.com".to_string(), 443, true))
    );
    assert_eq!(
        explicit_target("CONNECT", "example.com:443", None),
        Some(("example.com".to_string(), 443, true))
    );
    assert_eq!(explicit_target("CONNECT", "example.com", None), None);
    assert_eq!(explicit_target("CONNECT", "example.com:0", None), None);
    assert_eq!(
        explicit_target("CONNECT", "example.com:443", Some("other.test")),
        None
    );
    // Absolute-form takes http(s) URLs with default ports.
    assert_eq!(
        explicit_target("GET", "http://example.com/a?b=c", Some("example.com")),
        Some(("example.com".to_string(), 80, false))
    );
    assert_eq!(
        explicit_target("GET", "https://example.com:8443/a", None),
        Some(("example.com".to_string(), 8443, false))
    );
    assert_eq!(explicit_target("GET", "ftp://example.com/a", None), None);
    assert_eq!(
        explicit_target("GET", "http://example.com/", Some("other.test")),
        None
    );
    // Origin-form takes the destination from Host.
    assert_eq!(
        explicit_target("GET", "/a", Some("example.com")),
        Some(("example.com".to_string(), 80, false))
    );
    assert_eq!(
        explicit_target("GET", "/a", Some("example.com:8080")),
        Some(("example.com".to_string(), 8080, false))
    );
    assert_eq!(explicit_target("GET", "/a", None), None);
    assert_eq!(
        explicit_target("GET", "example.com", Some("example.com")),
        None
    );
    // Bracketed literals pass through; bare v6 is ambiguous.
    assert_eq!(
        explicit_target("CONNECT", "[::1]:443", None),
        Some(("::1".to_string(), 443, true))
    );
    assert_eq!(explicit_target("CONNECT", "::1", None), None);
}
