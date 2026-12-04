//! Time one framed file download: bytes received over wall-clock seconds.
//!
//! Usage: stream-throughput --socket PATH SANDBOX WORKSPACE FILE_PATH
//! Prints `bytes=<n> seconds=<s> mib_per_sec=<x>` for the evidence harness.

use std::env;
use std::time::Instant;

use enclave_client::Client;
use enclave_protocol::frame::FrameType;

fn main() {
    let args: Vec<String> = env::args().collect();
    let socket = arg(&args, "--socket").unwrap_or_else(|| exit("missing --socket PATH"));
    let positional: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .skip(1)
        .filter(|item| *item != "--socket" && Some(*item) != args_value(&args, "--socket"))
        .collect();
    if positional.len() != 3 {
        exit("usage: stream-throughput --socket PATH SANDBOX WORKSPACE FILE_PATH");
    }
    let (sandbox, workspace, path) = (positional[0], positional[1], positional[2]);

    let client = Client::new(socket);
    let mut stream = client
        .stream_file(sandbox, workspace, path, false, 0)
        .unwrap_or_else(|error| exit(&format!("open stream: {error}")));
    let started = Instant::now();
    let mut bytes = 0_u64;
    loop {
        match stream.read_frame() {
            Ok(None) => break,
            Ok(Some(frame)) => {
                if frame.frame_type == FrameType::Stdout {
                    bytes += frame.payload.len() as u64;
                }
            }
            Err(error) => exit(&format!("read frame: {error}")),
        }
    }
    let seconds = started.elapsed().as_secs_f64();
    println!(
        "bytes={bytes} seconds={seconds:.3} mib_per_sec={:.1}",
        bytes as f64 / seconds / 1_048_576.0
    );
}

fn arg(args: &[String], flag: &str) -> Option<String> {
    args_value(args, flag).map(str::to_string)
}

fn args_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.iter()
        .position(|item| item == flag)
        .and_then(|index| args.get(index + 1).map(String::as_str))
}

fn exit(message: &str) -> ! {
    eprintln!("stream-throughput: {message}");
    std::process::exit(2);
}
