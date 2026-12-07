use super::*;

#[test]
fn pump_ingests_records_and_stats_then_returns_on_eof() {
    let dir = temp_dir("pump");
    let (peer, pump_end) = UnixStream::pair().expect("socket pair");
    let workspace = format!("pump-ws-{}", std::process::id());
    let mut record = DecisionRecord::monitor_dns(
        "pump.example".to_string(),
        1,
        "10.200.0.10".parse().unwrap(),
        Protocol::Udp,
        "1.1.1.1:53".parse().unwrap(),
    );
    record.workspace = Some(workspace.clone());
    let line = serde_json::to_string(&NetdToDaemon::Record(Box::new(record))).expect("encode");
    let stats = serde_json::to_string(&NetdToDaemon::Stats(Default::default())).expect("encode");
    let mut peer = peer;
    use std::io::Write;
    peer.write_all(line.as_bytes()).expect("write record");
    peer.write_all(b"\n").expect("newline");
    peer.write_all(stats.as_bytes()).expect("write stats");
    peer.write_all(b"\n").expect("newline");
    drop(peer);

    let shutdown = Arc::new(AtomicBool::new(false));
    let mut reader = BufReader::new(pump_end);
    pump(&dir, &mut reader, &shutdown);

    let entries = decision_log::read_recent(&dir, None, Some(&workspace), None, 0, 10);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name.as_deref(), Some("pump.example"));
    assert!(entries[0].seq.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn control_connect_gives_up_promptly_on_shutdown() {
    let dir = temp_dir("connect");
    let missing = dir.join("nobody.sock");
    let shutdown = Arc::new(AtomicBool::new(true));
    let started = Instant::now();
    assert!(connect_control(&missing, &shutdown).is_err());
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "shutdown must short-circuit the retry loop"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
