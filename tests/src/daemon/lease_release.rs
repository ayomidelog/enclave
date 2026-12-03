use super::*;

#[test]
fn release_actions_accept_the_four_lifecycle_verbs() {
    for action in ["keep", "stop", "pause", "destroy"] {
        assert!(is_valid_action(action), "{action}");
    }
    assert!(is_valid_action("stop_sandbox"));
    assert!(!is_valid_action("explode"));
    assert!(!is_valid_action(""));
}

#[test]
fn release_requests_target_the_named_resource() {
    let workspace = request_for("stop", Some("demo"), Some("app")).expect("request");
    assert_eq!(workspace.action, "workspace.stop");
    let sandbox = request_for("destroy", Some("demo"), None).expect("request");
    assert_eq!(sandbox.action, "sandbox.destroy");
    assert!(request_for("stop", None, Some("app")).is_none());
    assert!(request_for("stop", None, None).is_none());
    assert!(request_for("explode", Some("demo"), None).is_none());
}
