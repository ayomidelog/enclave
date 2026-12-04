use super::*;

#[test]
fn parses_the_control_surface() {
    assert_eq!(
        Route::parse(Method::Get, "/v1/daemon").unwrap(),
        Route::DaemonInfo
    );
    assert_eq!(
        Route::parse(Method::Put, "/v1/sandboxes/demo").unwrap(),
        Route::EnsureSandbox("demo".into())
    );
    assert_eq!(
        Route::parse(Method::Get, "/v1/sandboxes/demo/workspaces/app/status").unwrap(),
        Route::WorkspaceAction("demo".into(), "app".into(), WorkspaceAction::Status)
    );
    assert_eq!(
        Route::parse(Method::Post, "/v1/sandboxes/demo/workspaces/app/snapshots").unwrap(),
        Route::WorkspaceAction("demo".into(), "app".into(), WorkspaceAction::SnapshotCreate)
    );
    assert_eq!(
        Route::parse(Method::Get, "/v1/sandboxes/demo/workspaces/app/processes").unwrap(),
        Route::Processes("demo".into(), "app".into())
    );
    assert_eq!(
        Route::parse(
            Method::Post,
            "/v1/sandboxes/demo/workspaces/app/processes/3/signal"
        )
        .unwrap(),
        Route::ProcessSignal("demo".into(), "app".into(), 3)
    );
    assert_eq!(
        Route::parse(
            Method::Post,
            "/v1/sandboxes/demo/workspaces/app/exec/stream"
        )
        .unwrap(),
        Route::ExecStream("demo".into(), "app".into())
    );
    assert_eq!(
        Route::parse(Method::Get, "/v1/health/live").unwrap(),
        Route::HealthLive
    );
    assert_eq!(
        Route::parse(Method::Get, "/v1/sandboxes/demo/workspaces/app/network").unwrap(),
        Route::WorkspaceNetworkGet("demo".into(), "app".into())
    );
    assert_eq!(
        Route::parse(Method::Post, "/v1/network/validate").unwrap(),
        Route::NetworkValidate
    );
    assert_eq!(
        Route::parse(Method::Post, "/v1/network/explain").unwrap(),
        Route::NetworkExplain
    );
    assert_eq!(
        Route::parse(Method::Get, "/v1/network/log").unwrap(),
        Route::NetworkLog
    );
    assert_eq!(
        Route::parse(Method::Get, "/v1/network/summary").unwrap(),
        Route::NetworkSummary
    );
    assert_eq!(
        Route::parse(
            Method::Post,
            "/v1/sandboxes/demo/workspaces/app/network/monitor"
        )
        .unwrap(),
        Route::WorkspaceNetworkMonitor("demo".into(), "app".into())
    );
}

#[test]
fn distinguishes_reads_from_mutations() {
    assert!(!Route::parse(Method::Get, "/v1/sandboxes/demo")
        .unwrap()
        .is_mutating());
    assert!(Route::parse(Method::Put, "/v1/sandboxes/demo")
        .unwrap()
        .is_mutating());
    assert!(
        Route::parse(Method::Delete, "/v1/sandboxes/demo/workspaces/app")
            .unwrap()
            .is_mutating()
    );
}

#[test]
fn rejects_unknown_routes() {
    let error = Route::parse(Method::Get, "/v1/unknown").expect_err("unknown route");
    assert_eq!(error.code, ErrorCode::PathNotFound);
}
