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

/// Read a process's starttime ticks from /proc, for job fixtures that name a
/// real process group.
fn proc_starttime_ticks(pid: u32) -> u64 {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("stat");
    let rest = raw.rsplit_once(") ").expect("stat shape").1;
    rest.split_whitespace()
        .nth(19)
        .expect("starttime field")
        .parse()
        .expect("starttime parses")
}

#[test]
fn cancel_escalates_past_a_term_ignoring_group() {
    let state_dir = test_state_dir("cancel-escalates");
    // A session leader that ignores SIGTERM but dies on SIGKILL, in its own
    // process group exactly like a detached job's helper.
    let mut leader = std::process::Command::new("setsid")
        .args(["sh", "-c", "trap '' TERM; while true; do sleep 5; done"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn leader");
    let pid = leader.id();
    // setsid forks: the group leader is the child, not necessarily `pid`.
    // Poll /proc for the process whose pgid equals its own pid near ours by
    // asking the child we spawned to report via its group: simplest robust
    // route is to read the spawned process's pgid from /proc/<pid>/stat when
    // it has not forked away, else find the sleep grandchild's group.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let (leader_pid, pgid) = loop {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let rest = stat
            .rsplit_once(") ")
            .map(|(_, r)| r.to_string())
            .unwrap_or_default();
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() > 3 {
            let child_pgid: i32 = fields[2].parse().unwrap_or(0);
            if child_pgid == pid as i32 {
                break (pid, child_pgid);
            }
        }
        // Spawned process forked (setsid -f semantics via setsid default when
        // already a group leader): find it as the parent of a sleep process
        // carrying its own pid as pgid.
        let mut found = None;
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let Ok(raw) = std::fs::read_to_string(entry.path().join("stat")) else {
                    continue;
                };
                let Some(rest) = raw.rsplit_once(") ") else {
                    continue;
                };
                let f: Vec<&str> = rest.1.split_whitespace().collect();
                if f.len() > 3 {
                    if let (Ok(child), Ok(child_pgid), Ok(ppid)) = (
                        entry.file_name().to_string_lossy().parse::<u32>(),
                        f[2].parse::<i32>(),
                        f[1].parse::<u32>(),
                    ) {
                        if child_pgid as u32 == child && ppid == pid {
                            found = Some((child, child_pgid));
                            break;
                        }
                    }
                }
            }
        }
        if let Some(pair) = found {
            break pair;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "leader group never appeared"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    };

    let mut job = JobRecord::new("sb", "ws", JobMode::Background, &["sh".to_string()]);
    job.status = JobStatus::Running;
    job.pid = Some(leader_pid);
    job.process_group = Some(pgid);
    job.starttime_ticks = Some(proc_starttime_ticks(leader_pid));
    persist(&state_dir, &job).expect("persist job");

    let (record, cancelled) = cancel(&state_dir, &job.id, "test cancel").expect("cancel");
    assert!(cancelled);
    assert_eq!(record.status, JobStatus::Cancelled);
    assert!(
        !super::super::processes::process_group_has_members(pgid, job.starttime_ticks),
        "the TERM-ignoring group must be dead after escalation"
    );
    let _ = leader.kill();
    let _ = leader.wait();
    let _ = std::fs::remove_dir_all(&state_dir);
}
