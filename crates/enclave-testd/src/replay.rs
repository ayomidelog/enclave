//! Offline replay of a recorded trace.
//!
//! Each connection consumes request/response pairs in order: the mock reads
//! one request chunk, then writes back the recorded response chunks that
//! followed it. Mid-stream reads therefore see the same bytes with the same
//! chunking as the live capture.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex};

use crate::proxy::TraceEvent;

pub fn replay(listen: &std::path::Path, trace_path: &std::path::Path) -> anyhow::Result<()> {
    let file = std::fs::File::open(trace_path)?;
    let mut events = VecDeque::new();
    for line in BufReader::new(file).lines() {
        let event: TraceEvent = serde_json::from_str(&line?)?;
        events.push_back(event);
    }
    if listen.exists() {
        std::fs::remove_file(listen)?;
    }
    let listener = UnixListener::bind(listen)?;
    let events = Arc::new(Mutex::new(events));
    for stream in listener.incoming() {
        let stream = stream?;
        let events = events.clone();
        std::thread::spawn(move || {
            if let Err(error) = serve_replay(stream, events) {
                eprintln!("testd replay: {error:#}");
            }
        });
    }
    Ok(())
}

fn serve_replay(
    mut stream: UnixStream,
    events: Arc<Mutex<VecDeque<TraceEvent>>>,
) -> anyhow::Result<()> {
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            return Ok(());
        }
        let mut events = events.lock().expect("trace lock");
        while let Some(event) = events.pop_front() {
            if event.direction == "request" {
                continue;
            }
            stream.write_all(&event.bytes)?;
            stream.flush()?;
            if events
                .front()
                .is_some_and(|next| next.direction == "request")
            {
                break;
            }
        }
        if events.is_empty() {
            return Ok(());
        }
    }
}
