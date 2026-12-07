use super::*;
use chrono::{SecondsFormat, Utc};

fn test_state_dir(name: &str) -> std::path::PathBuf {
    let dir =
        std::env::temp_dir().join(format!("enclave-jobs-test-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn finished_job(sandbox: &str, workspace: &str, finished_hours_ago: i64) -> JobRecord {
    let mut job = JobRecord::new(
        sandbox,
        workspace,
        JobMode::Foreground,
        &["echo".to_string(), "hi".to_string()],
    );
    job.status = JobStatus::Exited;
    job.exit_code = Some(0);
    let finished = Utc::now() - chrono::Duration::hours(finished_hours_ago);
    job.started_at =
        (finished - chrono::Duration::seconds(1)).to_rfc3339_opts(SecondsFormat::Millis, true);
    job.finished_at = Some(finished.to_rfc3339_opts(SecondsFormat::Millis, true));
    job
}

#[test]
fn purge_removes_old_terminal_jobs_and_keeps_running_ones() {
    let state_dir = test_state_dir("age");
    let mut running = JobRecord::new("sb", "ws", JobMode::Background, &["sleep".to_string()]);
    running.status = JobStatus::Running;
    persist(&state_dir, &running).unwrap();
    persist(&state_dir, &finished_job("sb", "ws", 1)).unwrap();
    let old = finished_job("sb", "ws", 49);
    persist(&state_dir, &old).unwrap();

    let removed = purge_terminal_beyond_retention(
        &state_dir,
        JobRetention {
            max_age_secs: 24 * 60 * 60,
            max_terminal_per_workspace: 200,
        },
        Utc::now(),
    )
    .unwrap();
    assert_eq!(removed, 1);

    let survivors = list(&state_dir).unwrap();
    assert_eq!(survivors.len(), 2);
    assert!(survivors.iter().any(|job| job.id == running.id));
    assert!(!survivors.iter().any(|job| job.id == old.id));
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn purge_keeps_only_the_newest_terminal_jobs_per_workspace() {
    let state_dir = test_state_dir("count");
    let mut ids = Vec::new();
    for hours_ago in [5, 4, 3, 2, 1] {
        let job = finished_job("sb", "ws", hours_ago);
        ids.push((hours_ago, job.id.clone()));
        persist(&state_dir, &job).unwrap();
    }
    // Another workspace is capped independently.
    let other = finished_job("sb", "other", 5);
    persist(&state_dir, &other).unwrap();

    let removed = purge_terminal_beyond_retention(
        &state_dir,
        JobRetention {
            max_age_secs: 24 * 60 * 60,
            max_terminal_per_workspace: 2,
        },
        Utc::now(),
    )
    .unwrap();
    assert_eq!(removed, 3);

    let survivors = list(&state_dir).unwrap();
    assert_eq!(survivors.len(), 3);
    // The two newest of ws survive; the other workspace keeps its one.
    assert!(survivors.iter().any(|job| job.id == ids[4].1));
    assert!(survivors.iter().any(|job| job.id == ids[3].1));
    assert!(survivors.iter().any(|job| job.id == other.id));
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn purge_never_ages_out_records_it_cannot_date() {
    let state_dir = test_state_dir("undated");
    let mut job = JobRecord::new("sb", "ws", JobMode::Foreground, &["true".to_string()]);
    job.status = JobStatus::Failed;
    job.started_at = "not-a-timestamp".to_string();
    job.finished_at = Some("also-not-a-timestamp".to_string());
    persist(&state_dir, &job).unwrap();

    let removed = purge_terminal_beyond_retention(
        &state_dir,
        JobRetention {
            max_age_secs: 1,
            max_terminal_per_workspace: 200,
        },
        Utc::now(),
    )
    .unwrap();
    assert_eq!(removed, 0);
    assert_eq!(list(&state_dir).unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&state_dir);
}
