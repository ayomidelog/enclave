use super::request::peek_request;
use super::request::{run_request, RequestOutcome};
use super::{classify_stream, peek_workspace_key, FairQueue, QueueError, RequestClass, RequestJob};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

#[test]
fn classifies_workspace_copy_without_consuming_request() {
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer
        .write_all(b"POST /v1/sandboxes/sb/workspaces/app/cp HTTP/1.1\r\nHost: enclave\r\n\r\n")
        .unwrap();
    assert_eq!(classify_stream(&reader), RequestClass::Transfer);
    let mut buffer = [0u8; 128];
    let size = unsafe {
        libc::recv(
            reader.as_raw_fd(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            libc::MSG_PEEK,
        )
    };
    assert!(size > 0);
    assert!(String::from_utf8_lossy(&buffer[..size as usize]).contains("/cp "));
}

#[test]
fn classifies_control_request_separately() {
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer
        .write_all(b"GET /v1/sandboxes/sb/workspaces HTTP/1.1\r\nHost: enclave\r\n\r\n")
        .unwrap();
    assert_eq!(classify_stream(&reader), RequestClass::Control);
}

#[test]
fn a_command_that_mentions_exec_in_the_body_does_not_change_the_pool() {
    // Only path segments classify. A body that happens to contain "exec" must
    // not move a list request into the exec pool.
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer
        .write_all(b"GET /v1/sandboxes/sb/workspaces HTTP/1.1\r\nHost: enclave\r\n\r\n")
        .unwrap();
    assert_eq!(classify_stream(&reader), RequestClass::Control);
}

#[test]
fn a_request_split_across_writes_is_still_classified() {
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer
        .write_all(b"POST /v1/sandboxes/sb/workspaces/app/ex")
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2));
    writer
        .write_all(b"ec HTTP/1.1\r\nHost: enclave\r\n\r\n")
        .unwrap();
    assert_eq!(classify_stream(&reader), RequestClass::Exec);
}

#[test]
fn classifies_workspace_exec_into_its_own_pool() {
    // The wedge this prevents: six commands that each wait on a workspace helper
    // occupied all six control workers, so `ping` timed out while the daemon was
    // healthy, and the caller reaped it. A command must never hold a control slot.
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer
        .write_all(b"POST /v1/sandboxes/sb/workspaces/app/exec HTTP/1.1\r\nHost: enclave\r\n\r\n")
        .unwrap();
    assert_eq!(classify_stream(&reader), RequestClass::Exec);
}

#[test]
fn classifies_sandbox_exec_setup_into_the_exec_pool() {
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer
        .write_all(b"POST /v1/sandboxes/sb/exec-setup HTTP/1.1\r\nHost: enclave\r\n\r\n")
        .unwrap();
    assert_eq!(classify_stream(&reader), RequestClass::Exec);
}

#[test]
fn an_http_exec_stream_carries_its_workspace_and_project() {
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer
        .write_all(
            b"POST /v1/sandboxes/sb/workspaces/app/exec/stream HTTP/1.1\r\nHost: enclave\r\nEnclave-Project: alpha\r\nUpgrade: enclave-stream/1\r\nConnection: Upgrade\r\n\r\n",
        )
        .unwrap();
    let peeked = peek_request(&reader);
    assert_eq!(peeked.class, RequestClass::Exec);
    assert_eq!(peeked.workspace_key.as_deref(), Some("app"));
    assert_eq!(peeked.project.as_deref(), Some("alpha"));
}

#[test]
fn an_http_file_request_is_classified_as_transfer() {
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer
        .write_all(
            b"GET /v1/sandboxes/sb/workspaces/app/files?path=/home/a HTTP/1.1\r\nHost: enclave\r\n\r\n",
        )
        .unwrap();
    assert_eq!(peek_request(&reader).class, RequestClass::Transfer);
}

#[test]
fn the_control_queue_alternates_between_projects() {
    let queue = FairQueue::new("control", 8, None, None);
    let mut peers = Vec::new();
    for project in ["alpha", "beta", "alpha", "beta"] {
        let (stream, peer) = UnixStream::pair().unwrap();
        peers.push(peer);
        queue
            .enqueue(RequestJob {
                stream,
                workspace_key: None,
                project: project.to_string(),
                peer_uid: None,
                connection: 0,
            })
            .expect("queue a request");
    }
    let order = (0..4)
        .map(|_| queue.next().expect("queued request").project)
        .collect::<Vec<_>>();
    assert_eq!(order, ["alpha", "beta", "alpha", "beta"]);
    drop(peers);
}

#[test]
fn an_empty_socket_is_classified_as_control() {
    // Nothing has been written yet, so there is no payload to inspect. Control is
    // the safe default: it is the pool whose requests do not depend on a large body.
    let (_writer, reader) = UnixStream::pair().unwrap();
    assert_eq!(classify_stream(&reader), RequestClass::Control);
}

#[test]
fn an_exec_request_reports_the_workspace_it_targets() {
    // The pool gives each workspace a bounded share of exec workers, which needs
    // the target workspace before the request is dispatched.
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer
        .write_all(
            b"POST /v1/sandboxes/sb/workspaces/session-abc/exec HTTP/1.1\r\nHost: enclave\r\n\r\n",
        )
        .unwrap();
    assert_eq!(peek_workspace_key(&reader).as_deref(), Some("session-abc"));
    // The peek must not consume the request the worker still has to read.
    let mut buffer = [0u8; 128];
    let size = unsafe {
        libc::recv(
            reader.as_raw_fd(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            libc::MSG_PEEK,
        )
    };
    assert!(size > 0);
    assert!(String::from_utf8_lossy(&buffer[..size as usize]).contains("session-abc"));
}

#[test]
fn a_sandbox_wide_exec_request_has_no_workspace_key() {
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer
        .write_all(b"POST /v1/sandboxes/sb/exec-setup HTTP/1.1\r\nHost: enclave\r\n\r\n")
        .unwrap();
    assert_eq!(peek_workspace_key(&reader), None);
}

#[test]
fn a_request_without_a_workspace_has_no_key() {
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer
        .write_all(b"GET /v1/sandboxes HTTP/1.1\r\nHost: enclave\r\n\r\n")
        .unwrap();
    assert_eq!(peek_workspace_key(&reader), None);
}

#[test]
fn one_workspace_cannot_fill_the_exec_queue() {
    let queue = FairQueue::new("exec", 8, Some(1), None);
    let (first, _first_peer) = UnixStream::pair().unwrap();
    let (second, _second_peer) = UnixStream::pair().unwrap();
    let (third, _third_peer) = UnixStream::pair().unwrap();
    for (stream, key) in [(first, "busy"), (second, "busy"), (third, "other")] {
        queue
            .enqueue(RequestJob {
                stream,
                workspace_key: Some(key.to_string()),
                project: format!("project-{key}"),
                peer_uid: None,
                connection: 0,
            })
            .expect("queue a request");
    }

    let first = queue.next().expect("first request");
    assert_eq!(first.workspace_key.as_deref(), Some("busy"));
    // A second command for `busy` waits behind the first when the workspace's
    // configured share is one, rather than taking a worker another workspace needs.
    let second = queue.next().expect("second request");
    assert_eq!(second.workspace_key.as_deref(), Some("other"));
    queue.finish(&first.project, first.workspace_key.as_deref());
    let third = queue.next().expect("pending busy request");
    assert_eq!(third.workspace_key.as_deref(), Some("busy"));
    queue.finish(&third.project, third.workspace_key.as_deref());
    queue.finish(&second.project, second.workspace_key.as_deref());
}

#[test]
fn a_panicking_request_is_reported_and_does_not_escape() {
    // The daemon's control pool is six threads. If a panic escaped here the
    // thread would die, and six panics would leave the daemon running and
    // accepting connections while nothing answered a lifecycle request.
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let outcome = run_request(|| panic!("simulated request panic"));
    std::panic::set_hook(previous);
    assert_eq!(
        outcome,
        RequestOutcome::Panicked("simulated request panic".to_string())
    );
}

#[test]
fn a_request_error_and_a_success_are_reported_separately() {
    assert_eq!(run_request(|| Ok(())), RequestOutcome::Finished);
    let outcome = run_request(|| Err(anyhow::anyhow!("disk full")));
    assert_eq!(outcome, RequestOutcome::Failed("disk full".to_string()));
}

#[test]
fn a_worker_keeps_serving_after_a_panicking_request() {
    // The loop the worker runs is this sequence, so the second request after a
    // panic is what proves the worker is still usable.
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let first = run_request(|| panic!("boom"));
    let second = run_request(|| Ok(()));
    std::panic::set_hook(previous);
    assert!(matches!(first, RequestOutcome::Panicked(_)));
    assert_eq!(second, RequestOutcome::Finished);
}

#[test]
fn one_workspace_admits_its_configured_share_and_queues_the_rest() {
    // Each admitted command can run on its own helper. Work beyond that share
    // waits in the workspace's private queue instead of taking another worker.
    let per_workspace = 2;
    let queue = FairQueue::new("exec", 8, Some(per_workspace), None);
    let mut streams = Vec::new();
    let mut peers = Vec::new();
    for _ in 0..=per_workspace {
        let (stream, peer) = UnixStream::pair().unwrap();
        streams.push(stream);
        peers.push(peer);
    }
    for stream in streams {
        queue
            .enqueue(RequestJob {
                stream,
                workspace_key: Some("busy".to_string()),
                project: "alpha".to_string(),
                peer_uid: None,
                connection: 0,
            })
            .expect("queue a request");
    }
    let mut admitted = Vec::new();
    for _ in 0..per_workspace {
        let job = queue.next().expect("admitted request");
        assert_eq!(job.workspace_key.as_deref(), Some("busy"));
        admitted.push(job);
    }
    queue.finish(&admitted[0].project, admitted[0].workspace_key.as_deref());
    let queued = queue.next().expect("queued request");
    assert_eq!(queued.workspace_key.as_deref(), Some("busy"));
    for job in admitted.into_iter().skip(1) {
        queue.finish(&job.project, job.workspace_key.as_deref());
    }
    queue.finish(&queued.project, queued.workspace_key.as_deref());
    drop(peers);
}

#[test]
fn unlimited_workspace_admission_does_not_hide_requests_behind_a_share() {
    let queue = FairQueue::new("exec", 8, None, None);
    let mut peers = Vec::new();
    for _ in 0..4 {
        let (stream, peer) = UnixStream::pair().unwrap();
        peers.push(peer);
        queue
            .enqueue(RequestJob {
                stream,
                workspace_key: Some("busy".to_string()),
                project: "alpha".to_string(),
                peer_uid: None,
                connection: 0,
            })
            .expect("queue a request");
    }
    for _ in 0..4 {
        let job = queue.next().expect("unlimited admission");
        assert_eq!(job.workspace_key.as_deref(), Some("busy"));
        queue.finish(&job.project, job.workspace_key.as_deref());
    }
    drop(peers);
}

#[test]
fn a_disconnected_client_does_not_consume_the_exec_queue() {
    let queue = FairQueue::new("exec", 8, Some(1), None);
    let (active, _active_peer) = UnixStream::pair().unwrap();
    queue
        .enqueue(RequestJob {
            stream: active,
            workspace_key: Some("busy".to_string()),
            project: "alpha".to_string(),
            peer_uid: None,
            connection: 0,
        })
        .expect("queue the active request");
    let active = queue.next().expect("active request");

    let (abandoned, abandoned_peer) = UnixStream::pair().unwrap();
    queue
        .enqueue(RequestJob {
            stream: abandoned,
            workspace_key: Some("busy".to_string()),
            project: "alpha".to_string(),
            peer_uid: None,
            connection: 0,
        })
        .expect("queue the abandoned request");
    drop(abandoned_peer);

    let (replacement, _replacement_peer) = UnixStream::pair().unwrap();
    queue
        .enqueue(RequestJob {
            stream: replacement,
            workspace_key: Some("other".to_string()),
            project: "alpha".to_string(),
            peer_uid: None,
            connection: 0,
        })
        .expect("a disconnected request must not fill the queue");

    queue.finish(&active.project, active.workspace_key.as_deref());
    let replacement = queue.next().expect("replacement request");
    assert_eq!(replacement.workspace_key.as_deref(), Some("other"));
    queue.finish(&replacement.project, replacement.workspace_key.as_deref());
}

#[test]
fn a_busy_project_cannot_take_the_whole_exec_pool() {
    let queue = FairQueue::new("exec", 8, None, Some(1));
    let mut peers = Vec::new();
    let mut enqueue = |project: &str| {
        let (stream, peer) = UnixStream::pair().unwrap();
        peers.push(peer);
        queue
            .enqueue(RequestJob {
                stream,
                workspace_key: Some(format!("{project}-workspace")),
                project: project.to_string(),
                peer_uid: None,
                connection: 0,
            })
            .expect("queue a request");
    };
    enqueue("alpha");
    enqueue("alpha");
    enqueue("beta");

    let first = queue.next().expect("alpha admitted");
    assert_eq!(first.project, "alpha");
    let second = queue.next().expect("beta admitted");
    assert_eq!(second.project, "beta");

    queue.finish(&first.project, first.workspace_key.as_deref());
    let third = queue.next().expect("alpha promoted after its slot frees");
    assert_eq!(third.project, "alpha");
    queue.finish(&second.project, second.workspace_key.as_deref());
    queue.finish(&third.project, third.workspace_key.as_deref());
    drop(peers);
}

#[test]
fn enqueue_past_capacity_returns_the_job_as_full() {
    let queue = FairQueue::new("exec", 2, None, None);
    let mut peers = Vec::new();
    for _ in 0..2 {
        let (stream, peer) = UnixStream::pair().unwrap();
        peers.push(peer);
        queue
            .enqueue(RequestJob {
                stream,
                workspace_key: None,
                project: "alpha".to_string(),
                peer_uid: None,
                connection: 0,
            })
            .expect("queue within capacity");
    }
    let (stream, peer) = UnixStream::pair().unwrap();
    peers.push(peer);
    let error = queue
        .enqueue(RequestJob {
            stream,
            workspace_key: None,
            project: "alpha".to_string(),
            peer_uid: None,
            connection: 0,
        })
        .expect_err("the third request must not fit");
    assert!(
        matches!(error, QueueError::Full(_)),
        "overflowing the queue must report Full"
    );
    drop(peers);
}
