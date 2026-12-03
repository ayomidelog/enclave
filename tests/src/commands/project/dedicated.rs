use super::*;

#[test]
fn shutdown_report_names_states_errors_and_remainder() {
    let text = render_shutdown(
        "demo",
        &serde_json::json!({
            "mode": "stop",
            "results": [
                { "sandbox": "a", "workspace": "app", "state": "stopped" },
                { "sandbox": "b", "state": "stopped" },
                {
                    "sandbox": "c",
                    "workspace": "app",
                    "state": "failed",
                    "error": { "code": "OPERATION_TIMEOUT", "message": "budget over" },
                },
            ],
            "remaining": [{ "sandbox": "c", "workspace": "app" }],
        }),
    );
    assert!(text.contains("project demo shutdown (stop)"), "{text}");
    assert!(text.contains("a/app: stopped"), "{text}");
    assert!(text.contains("b: stopped"), "{text}");
    assert!(
        text.contains("c/app: failed (OPERATION_TIMEOUT: budget over)"),
        "{text}"
    );
    assert!(text.contains("remaining:\n  c/app"), "{text}");
}

#[test]
fn shutdown_report_says_when_nothing_remains() {
    let text = render_shutdown(
        "demo",
        &serde_json::json!({ "mode": "keep", "results": [], "remaining": [] }),
    );
    assert!(text.contains("nothing remains"), "{text}");
}
