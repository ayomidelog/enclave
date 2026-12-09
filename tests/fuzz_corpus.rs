//! Stable corpus runs for the fuzz targets.
//!
//! `cargo fuzz` needs nightly libfuzzer, which this toolchain does not have,
//! so the same parser entry points get exercised here: every checked-in seed
//! plus deterministic mutations. Failures print the offending input. Scale
//! with FUZZ_ITERS (default 2000 per target).

use std::path::PathBuf;

fn iters() -> usize {
    std::env::var("FUZZ_ITERS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(2000)
}

fn seeds(target: &str) -> Vec<Vec<u8>> {
    let dir: PathBuf = [env!("CARGO_MANIFEST_DIR"), "fuzz", "seeds", target]
        .iter()
        .collect();
    let mut seeds = Vec::new();
    let entries =
        std::fs::read_dir(&dir).unwrap_or_else(|_| panic!("missing seed dir {}", dir.display()));
    for entry in entries {
        let path = entry.expect("seed entry").path();
        if path.is_file() {
            seeds.push(std::fs::read(&path).expect("read seed"));
        }
    }
    assert!(!seeds.is_empty(), "no seeds for {target}");
    seeds
}

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn mutate(rng: &mut XorShift, seed: &[u8]) -> Vec<u8> {
    if seed.is_empty() {
        return vec![rng.next() as u8];
    }
    let mut bytes = seed.to_vec();
    let flips = 1 + (rng.next() % 4) as usize;
    for _ in 0..flips {
        let at = (rng.next() as usize) % bytes.len();
        match rng.next() % 4 {
            0 => bytes[at] ^= 1 << (rng.next() % 8),
            1 => bytes[at] = rng.next() as u8,
            2 => bytes.insert((rng.next() as usize) % (bytes.len() + 1), rng.next() as u8),
            _ => {
                bytes.remove(at);
            }
        }
        if bytes.is_empty() {
            bytes.push(rng.next() as u8);
        }
    }
    if rng.next() % 3 == 0 {
        bytes.truncate((rng.next() as usize) % (bytes.len() + 1));
    }
    bytes
}

fn run_case(target: &str, input: &[u8], invoke: &dyn Fn(&[u8])) {
    let owned = input.to_vec();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| invoke(&owned)));
    if let Err(payload) = result {
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| {
                payload
                    .downcast_ref::<&str>()
                    .map(|message| (*message).to_string())
            })
            .unwrap_or_else(|| "unknown panic".to_string());
        panic!(
            "{target} panicked on input ({} bytes, hex prefix {:02x?}): {message}",
            owned.len(),
            &owned[..owned.len().min(64)],
        );
    }
}

fn run_target(target: &str, invoke: &dyn Fn(&[u8])) {
    let seeds = seeds(target);
    for seed in &seeds {
        run_case(target, seed, invoke);
    }
    let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
    for _ in 0..iters() {
        let seed = &seeds[(rng.next() as usize) % seeds.len()];
        let input = mutate(&mut rng, seed);
        run_case(target, &input, invoke);
    }
}

#[test]
fn corpus_frame_decode_never_panics() {
    run_target("frame_decode", &|input| {
        let mut cursor = std::io::Cursor::new(input);
        while let Ok(Some(frame)) =
            enclave_protocol::frame::Frame::decode(&mut cursor).map_err(|_| ())
        {
            std::hint::black_box(frame.payload.len());
        }
    });
}

#[test]
fn corpus_http_parse_never_panics() {
    run_target("http_parse", &|input| {
        let mut cursor = std::io::Cursor::new(input);
        let mut reader = std::io::BufReader::new(&mut cursor);
        while let Ok(Some(request)) =
            enclave_protocol::http::HttpRequest::parse(&mut reader, 1024 * 1024, 64 * 1024 * 1024)
                .map_err(|_| ())
        {
            std::hint::black_box(request.path.len());
        }
    });
}

#[test]
fn corpus_template_parse_never_panics() {
    run_target("template_parse", &|input| {
        if let Ok(text) = std::str::from_utf8(input) {
            let _ = enclave::workspace::TemplateSpec::parse(text);
            let _ = enclave::enclavefile::parse_enclavefile(text);
        }
    });
}

#[test]
fn corpus_policy_parse_never_panics() {
    run_target("policy_parse", &|input| {
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(input) {
            if let Ok(policy) =
                serde_json::from_value::<enclave::workspace::WorkspaceNetworkPolicy>(value)
            {
                let _ = policy.validate();
                let _ = policy.digest();
            }
        }
    });
}
