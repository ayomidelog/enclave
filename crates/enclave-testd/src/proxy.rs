//! A recording proxy between an SDK and a real daemon.
//!
//! Every request line plus body and every response is appended to a JSON-lines
//! trace. Frame bytes on upgraded connections are captured verbatim so a
//! replay reproduces stalls and chunking exactly.

use std::io::Read;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceEvent {
    pub direction: String,
    #[serde(with = "byte_string")]
    pub bytes: Vec<u8>,
}

mod byte_string {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .encode(bytes)
            .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        use base64::Engine;
        let raw = String::deserialize(deserializer)?;
        base64::engine::general_purpose::STANDARD
            .decode(raw.trim())
            .map_err(serde::de::Error::custom)
    }
}

pub fn record(
    listen: &std::path::Path,
    upstream: &std::path::Path,
    trace_path: &std::path::Path,
) -> anyhow::Result<()> {
    if listen.exists() {
        std::fs::remove_file(listen)?;
    }
    let listener = UnixListener::bind(listen)?;
    let trace = Arc::new(Mutex::new(
        std::fs::File::create(trace_path).map(std::io::BufWriter::new)?,
    ));
    for stream in listener.incoming() {
        let downstream = stream?;
        let upstream = UnixStream::connect(upstream)?;
        let trace = trace.clone();
        std::thread::spawn(move || {
            if let Err(error) = pump(downstream, upstream, trace) {
                eprintln!("testd record: {error:#}");
            }
        });
    }
    Ok(())
}

fn pump(
    downstream: UnixStream,
    upstream: UnixStream,
    trace: Arc<Mutex<std::io::BufWriter<std::fs::File>>>,
) -> anyhow::Result<()> {
    let mut down_read = downstream.try_clone()?;
    let mut down_write = downstream;
    let mut up_read = upstream.try_clone()?;
    let mut up_write = upstream;
    let trace_up = trace.clone();
    let to_upstream = std::thread::spawn(move || {
        copy_labeled(&mut down_read, &mut up_write, "request", trace_up)
    });
    let from_upstream = copy_labeled(&mut up_read, &mut down_write, "response", trace);
    let _ = to_upstream.join();
    from_upstream
}

fn copy_labeled(
    reader: &mut UnixStream,
    writer: &mut UnixStream,
    direction: &str,
    trace: Arc<Mutex<std::io::BufWriter<std::fs::File>>>,
) -> anyhow::Result<()> {
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            let _ = writer.shutdown(std::net::Shutdown::Write);
            return Ok(());
        }
        writer.write_all(&buffer[..read])?;
        writer.flush()?;
        let event = TraceEvent {
            direction: direction.to_string(),
            bytes: buffer[..read].to_vec(),
        };
        let mut trace = trace.lock().expect("trace lock");
        serde_json::to_writer(&mut *trace, &event)?;
        use std::io::Write;
        trace.write_all(b"\n")?;
        trace.flush()?;
    }
}
