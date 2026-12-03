use std::fs;
use std::hint::black_box;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use enclave::registry::{ensure_registry, with_registry, Registry};

#[derive(Clone, Copy)]
struct ResourceUsage {
    user_seconds: f64,
    system_seconds: f64,
    max_rss_kib: i64,
}

fn resource_usage() -> ResourceUsage {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    let result = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    assert_eq!(result, 0, "getrusage failed");
    let usage = unsafe { usage.assume_init() };
    ResourceUsage {
        user_seconds: usage.ru_utime.tv_sec as f64 + usage.ru_utime.tv_usec as f64 / 1e6,
        system_seconds: usage.ru_stime.tv_sec as f64 + usage.ru_stime.tv_usec as f64 / 1e6,
        max_rss_kib: usage.ru_maxrss,
    }
}

fn print_usage(prefix: &str, before: ResourceUsage, after: ResourceUsage) {
    println!(
        "{prefix}_cpu_seconds={:.6}",
        (after.user_seconds - before.user_seconds) + (after.system_seconds - before.system_seconds)
    );
    println!(
        "{prefix}_user_seconds={:.6}",
        after.user_seconds - before.user_seconds
    );
    println!(
        "{prefix}_system_seconds={:.6}",
        after.system_seconds - before.system_seconds
    );
    println!("{prefix}_max_rss_kib={}", after.max_rss_kib);
}

fn temp_state() -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "enclave-performance-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos()
    ));
    fs::create_dir_all(&path).expect("create benchmark state");
    path
}

#[test]
#[ignore = "performance benchmark"]
fn registry_read_cache_benchmark() {
    let state = temp_state();
    ensure_registry(&state).expect("initialize registry");
    let registry_path = state.join("registry.json");
    let payload = serde_json::to_vec(&Registry::default()).expect("serialize registry");
    fs::write(&registry_path, payload).expect("write registry");

    let cold_start = Instant::now();
    let mut cold_value = 0u32;
    for _ in 0..1_000 {
        let raw = fs::read(&registry_path).expect("read registry");
        let registry: Registry = serde_json::from_slice(&raw).expect("parse registry");
        cold_value = cold_value.wrapping_add(registry.version);
    }
    let cold_elapsed = cold_start.elapsed();

    let warm_start = Instant::now();
    let mut warm_value = 0u32;
    for _ in 0..1_000 {
        warm_value = warm_value.wrapping_add(
            with_registry(&state, |registry| Ok(registry.version)).expect("cached registry read"),
        );
    }
    let warm_elapsed = warm_start.elapsed();

    black_box((cold_value, warm_value));
    println!("benchmark=registry_read iterations=1000");
    println!("cold_parse_seconds={:.9}", cold_elapsed.as_secs_f64());
    println!("cached_read_seconds={:.9}", warm_elapsed.as_secs_f64());
    println!(
        "speedup={:.2}x",
        cold_elapsed.as_secs_f64() / warm_elapsed.as_secs_f64()
    );
    let _ = fs::remove_dir_all(state);
}

#[test]
#[ignore = "performance benchmark"]
fn single_file_archive_benchmark() {
    let state = temp_state();
    let source = state.join("fixture.bin");
    let output = state.join("archive.tar");
    let file = fs::File::create(&source).expect("create fixture");
    file.set_len(16 * 1024 * 1024).expect("size fixture");

    let external_usage_before = resource_usage();
    let external_start = Instant::now();
    for _ in 0..10 {
        let status = Command::new("tar")
            .args([
                "-C",
                state.to_str().expect("state path"),
                "-cf",
                output.to_str().expect("output path"),
                "--",
                "fixture.bin",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("run tar");
        assert!(status.success());
    }
    let external_elapsed = external_start.elapsed();
    let external_usage_after = resource_usage();

    let rust_usage_before = resource_usage();
    let rust_start = Instant::now();
    for _ in 0..10 {
        let output_file = fs::File::create(&output).expect("create archive output");
        let mut archive = tar::Builder::new(output_file);
        archive
            .append_path_with_name(&source, "fixture.bin")
            .expect("append fixture");
        archive.finish().expect("finish archive");
    }
    let rust_elapsed = rust_start.elapsed();
    let rust_usage_after = resource_usage();
    black_box((external_elapsed, rust_elapsed));
    println!("benchmark=single_file_archive iterations=10 bytes=16777216");
    println!("external_tar_seconds={:.9}", external_elapsed.as_secs_f64());
    println!("rust_archive_seconds={:.9}", rust_elapsed.as_secs_f64());
    println!(
        "speedup={:.2}x",
        external_elapsed.as_secs_f64() / rust_elapsed.as_secs_f64()
    );
    print_usage("external_tar", external_usage_before, external_usage_after);
    print_usage("rust_archive", rust_usage_before, rust_usage_after);
    println!(
        "rust_archive_bytes_per_second={:.3}",
        (10.0 * 16.0 * 1024.0 * 1024.0) / rust_elapsed.as_secs_f64()
    );
    let _ = fs::remove_dir_all(state);
}

#[test]
#[ignore = "performance benchmark"]
fn many_file_archive_benchmark() {
    let state = temp_state();
    let source = state.join("many");
    let output = state.join("archive.tar");
    fs::create_dir_all(&source).expect("create many-file fixture");
    let file_count = std::env::var("ENCLAVE_PERF_MANY_FILES")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(1_000);
    for index in 0..file_count {
        fs::write(source.join(format!("file-{index:04}.bin")), [0u8; 4096])
            .expect("write many-file fixture");
    }

    let external_usage_before = resource_usage();
    let external_start = Instant::now();
    for _ in 0..3 {
        let status = Command::new("tar")
            .args([
                "-C",
                state.to_str().expect("state path"),
                "-cf",
                output.to_str().expect("output path"),
                "--",
                "many",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("run tar");
        assert!(status.success());
    }
    let external_elapsed = external_start.elapsed();
    let external_usage_after = resource_usage();

    let rust_usage_before = resource_usage();
    let rust_start = Instant::now();
    for _ in 0..3 {
        let output_file = fs::File::create(&output).expect("create archive output");
        let mut archive = tar::Builder::new(output_file);
        archive
            .append_dir_all("many", &source)
            .expect("append many-file fixture");
        archive.finish().expect("finish archive");
    }
    let rust_elapsed = rust_start.elapsed();
    let rust_usage_after = resource_usage();
    black_box((external_elapsed, rust_elapsed));
    println!(
        "benchmark=many_file_archive iterations=3 files={} bytes={}",
        file_count,
        file_count * 4096
    );
    println!("external_tar_seconds={:.9}", external_elapsed.as_secs_f64());
    println!("rust_archive_seconds={:.9}", rust_elapsed.as_secs_f64());
    println!(
        "speedup={:.2}x",
        external_elapsed.as_secs_f64() / rust_elapsed.as_secs_f64()
    );
    print_usage("external_tar", external_usage_before, external_usage_after);
    print_usage("rust_archive", rust_usage_before, rust_usage_after);
    println!(
        "rust_archive_files_per_second={:.3}",
        (3.0 * file_count as f64) / rust_elapsed.as_secs_f64()
    );
    let _ = fs::remove_dir_all(state);
}

fn testd_socket(scenario: serde_json::Value) -> PathBuf {
    let dir = temp_state();
    let socket = dir.join("testd.sock");
    let scenario: enclave_testd::Scenario =
        serde_json::from_value(scenario).expect("scenario parses");
    let socket_clone = socket.clone();
    std::thread::spawn(move || enclave_testd::serve(&socket_clone, scenario).expect("serve"));
    let deadline = Instant::now() + std::time::Duration::from_secs(10);
    while !socket.exists() && Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(socket.exists(), "testd did not bind");
    socket
}

#[test]
#[ignore = "performance benchmark"]
fn envelope_round_trip_benchmark() {
    let socket = testd_socket(serde_json::json!({
        "routes": [{"method": "GET", "path": "/v1/daemon", "body": {"version": "testd"}}],
    }));
    let client = enclave_client::Client::new(&socket);
    client.get("/v1/daemon").expect("warm up");
    let iterations = 500;
    let start = Instant::now();
    for _ in 0..iterations {
        let reply: serde_json::Value = client.get("/v1/daemon").expect("request");
        black_box(reply);
    }
    let elapsed = start.elapsed();
    println!("benchmark=envelope_round_trip iterations={iterations}");
    println!("total_seconds={:.9}", elapsed.as_secs_f64());
    println!(
        "requests_per_second={:.1}",
        iterations as f64 / elapsed.as_secs_f64()
    );
    println!(
        "mean_rtt_microseconds={:.1}",
        elapsed.as_secs_f64() * 1e6 / iterations as f64
    );
    let _ = fs::remove_dir_all(socket.parent().expect("parent"));
}

#[test]
#[ignore = "performance benchmark"]
fn frame_stream_throughput_benchmark() {
    use base64::Engine;
    let chunk = base64::engine::general_purpose::STANDARD.encode(vec![0xABu8; 64 * 1024]);
    let frames: Vec<serde_json::Value> = (0..32)
        .map(|_| serde_json::json!({"type": "stdout", "payload_b64": chunk}))
        .collect();
    let socket = testd_socket(serde_json::json!({
        "routes": [{"method": "GET", "path_prefix": "/v1/sandboxes/",
                    "frames": frames}],
    }));
    let client = enclave_client::Client::new(&socket);
    let mut stream = client
        .stream_file("sb", "ws", "/x", false, 0)
        .expect("open stream");
    let mut bytes = 0u64;
    let start = Instant::now();
    while let Some(frame) = stream.read_frame().expect("frame") {
        bytes += frame.payload.len() as u64;
    }
    let elapsed = start.elapsed();
    println!("benchmark=frame_stream_throughput bytes={bytes}");
    println!("total_seconds={:.9}", elapsed.as_secs_f64());
    println!(
        "mebibytes_per_second={:.2}",
        bytes as f64 / elapsed.as_secs_f64() / (1024.0 * 1024.0)
    );
    let _ = fs::remove_dir_all(socket.parent().expect("parent"));
}
