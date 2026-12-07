use super::*;

pub(super) fn execute(
    route: &Route,
    request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        Route::Processes(sandbox, workspace) => {
            super::super::processes::list(request, sandbox, workspace, env)
        }
        Route::Process(sandbox, workspace, pid) => {
            super::super::processes::get(sandbox, workspace, *pid, env)
        }
        Route::ProcessKillAll(sandbox, workspace) => {
            super::super::processes::kill_all(sandbox, workspace, body, env)
        }
        Route::ProcessSignal(sandbox, workspace, pid) => {
            super::super::processes::signal(sandbox, workspace, *pid, body, env)
        }
        Route::ProcessKill(sandbox, workspace, pid) => {
            super::super::processes::kill(sandbox, workspace, *pid, env)
        }
        Route::Jobs(sandbox, workspace) => super::super::processes::jobs(sandbox, workspace, env),
        Route::JobCancel(sandbox, workspace, job) => {
            super::super::processes::cancel_job(sandbox, workspace, job, env)
        }
        _ => Err(ApiError::new(
            ErrorCode::Internal,
            "route reached the wrong handler",
        )),
    }
}
