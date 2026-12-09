use super::*;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};

const KEY_B64: &str = "RWSF9LoKT2+G62LQNX+4jQCQjo7N5+mQ7RETEodKeVSS0rkJp0hPqSka";
const FEED_V1: &str = "evil.test\n";
const SIG_V1: &str = "untrusted comment: signature from minisign secret key\nRUSF9LoKT2+G6yefh/nPt2lc8rjCWM3+v/dbjui4PrIM/aKf36CVVe8fxMIMwTFEUAjdSg6ax6y3MdoE+OsITTaNEpPz6qwhBwA=\ntrusted comment: timestamp:1796434308\tfile:feed.txt\thashed\nRDllGi/slS+iDCmC1652gQn1QSWoXwDLEwWb186gTtOpSBaOUtN/WOp+YMPwYJkTHxb4MHaaAuomjBCP4M1MAA==\n";
const FEED_V2: &str = "evil.test\ntracker.test\n";
const SIG_V2: &str = "untrusted comment: signature from minisign secret key\nRUSF9LoKT2+G634lZQwvYGY1ZNfEx2An0Pak3j6gtVzdAZ0/WB5U7vjVwJmPAFoVphx3+qwjtrekRLc/vcy1HZA52NwGWHrSigQ=\ntrusted comment: timestamp:1796434317\tfile:feed2.txt\thashed\n5VcvXd3ylRydKE3jwiqFFKXi8bc4HtZo1aHDh+/J8G9fiiB9bO6FspYiNODQaBO0UhaPlfEwTTsOFrsDxWqqDg==\n";

fn state_dir(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("enclave-feeds-{case}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    dir
}

fn feed_config(url: &str) -> super::super::lists::FeedConfig {
    super::super::lists::FeedConfig {
        url: url.to_string(),
        format: enclave_netpolicy::lists::ListFormat::Plain,
        strict: false,
        channel: "stable".to_string(),
        refresh_secs: 3600,
        digest: None,
        minisign_key: Some(KEY_B64.to_string()),
        min_entries: None,
        max_growth_ratio: 10.0,
        max_bytes: 1024 * 1024,
    }
}

/// Minimal HTTP/1.0 stub: serves `body` with an etag, honors
/// If-None-Match with 304, and serves `extra` at a second path.
struct Stub {
    addr: std::net::SocketAddr,
    hits: Arc<AtomicUsize>,
}

fn serve_stub(body: &'static str, extra: &'static [(&'static str, &'static str)]) -> Stub {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub");
    let addr = listener.local_addr().expect("stub addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten().take(32) {
            counter.fetch_add(1, Ordering::Relaxed);
            let mut head = vec![0u8; 4096];
            stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let Ok(n) = stream.read(&mut head) else {
                continue;
            };
            let head = String::from_utf8_lossy(&head[..n]).into_owned();
            let path = head
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");
            let payload = extra
                .iter()
                .find(|(route, _)| *route == path)
                .map(|(_, text)| *text)
                .or(if path == "/feed.txt" {
                    Some(body)
                } else {
                    None
                });
            let lowered = head.to_ascii_lowercase();
            let response = match payload {
                None => "HTTP/1.0 404 nope\r\nContent-Length: 0\r\n\r\n".to_string(),
                Some(_) if lowered.contains("if-none-match: \"v1\"") && path == "/feed.txt" => {
                    "HTTP/1.0 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 0\r\n\r\n"
                        .to_string()
                }
                Some(text) => {
                    format!(
                        "HTTP/1.0 200 OK\r\nETag: \"v1\"\r\nContent-Length: {}\r\n\r\n{}",
                        text.len(),
                        text
                    )
                }
            };
            let _ = stream.write_all(response.as_bytes());
        }
    });
    Stub { addr, hits }
}

#[test]
fn feed_config_validation_is_strict_about_shape() {
    let mut config = feed_config("https://feeds.test/a.txt");
    assert!(validate_feed_config(&config).is_ok());
    config.url = "http://feeds.test/a.txt".to_string();
    assert!(validate_feed_config(&config).is_err());
    config.url = "http://127.0.0.1:9/a.txt".to_string();
    assert!(validate_feed_config(&config).is_ok());
    config.url = "https://feeds.test/a.txt".to_string();
    config.refresh_secs = 5;
    assert!(validate_feed_config(&config).is_err());
    config.refresh_secs = 3600;
    config.max_growth_ratio = 0.5;
    assert!(validate_feed_config(&config).is_err());
    config.max_growth_ratio = 10.0;
    config.digest = Some("xyz".to_string());
    assert!(validate_feed_config(&config).is_err());
    config.digest = None;
    config.minisign_key = Some("not-a-key".to_string());
    assert!(validate_feed_config(&config).is_err());
}

#[test]
fn minisign_vectors_verify_and_tampering_fails() {
    assert!(verify_minisign(KEY_B64, SIG_V1.as_bytes(), FEED_V1.as_bytes()).is_ok());
    assert!(verify_minisign(KEY_B64, SIG_V2.as_bytes(), FEED_V2.as_bytes()).is_ok());
    assert!(verify_minisign(KEY_B64, SIG_V1.as_bytes(), FEED_V2.as_bytes()).is_err());
    assert!(verify_minisign(KEY_B64, b"garbage", FEED_V1.as_bytes()).is_err());
    // Full .pub text works too, not just bare base64.
    let full = "untrusted comment: minisign public key EB866F4F0ABAF485\nRWSF9LoKT2+G62LQNX+4jQCQjo7N5+mQ7RETEodKeVSS0rkJp0hPqSka\n";
    assert!(verify_minisign(full, SIG_V1.as_bytes(), FEED_V1.as_bytes()).is_ok());
}

#[test]
fn refresh_accepts_moves_channel_and_honors_conditional() {
    let dir = state_dir("accept");
    let stub = serve_stub(FEED_V1, &[("/feed.txt.minisig", SIG_V1)]);
    let name = "ads";
    super::super::lists::compile_version(
        &dir,
        name,
        enclave_netpolicy::lists::ListFormat::Plain,
        "seed.test\n",
        false,
    )
    .expect("seed");
    let config = feed_config(&format!("http://{}/feed.txt", stub.addr));
    super::super::lists::set_feed(&dir, name, config).expect("attach");
    let first = refresh_one(&dir, name).expect("refreshes");
    assert_eq!(first.version.as_deref(), Some("2"));
    assert_eq!(first.entries, 1);
    assert!(!first.kept_last_good);
    assert!(first.error.is_none());
    let resolved = super::super::lists::resolve(&dir, name, "stable").expect("channel resolves");
    assert_eq!(resolved.version, "2");
    // Unchanged content: conditional GET short-circuits, no new version.
    let second = refresh_one(&dir, name).expect("refreshes");
    assert!(second.version.is_none());
    assert!(second.kept_last_good);
    assert!(stub.hits.load(Ordering::Relaxed) >= 3);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn off_policy_redirects_refuse_instead_of_parsing() {
    let dir = state_dir("redirect");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub");
    let addr = listener.local_addr().expect("stub addr");
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten().take(4) {
            let mut head = vec![0u8; 1024];
            stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let _ = stream.read(&mut head);
            let _ = stream.write_all(
                b"HTTP/1.0 302 Found\r\nLocation: http://example.com/feed\r\nContent-Length: 11\r\n\r\nev.example\n",
            );
        }
    });
    let name = "ads";
    super::super::lists::compile_version(
        &dir,
        name,
        enclave_netpolicy::lists::ListFormat::Plain,
        "seed.test\n",
        false,
    )
    .expect("seed");
    let config = feed_config(&format!("http://{addr}/feed.txt"));
    super::super::lists::set_feed(&dir, name, config).expect("attach");
    let outcome = refresh_one(&dir, name).expect("refreshes");
    assert!(outcome.version.is_none());
    assert!(outcome.kept_last_good);
    assert!(
        outcome
            .error
            .as_deref()
            .unwrap_or("")
            .contains("redirects outside"),
        "unexpected: {:?}",
        outcome.error
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn guards_keep_last_good_on_shrink_poison_and_sig_failure() {
    let dir = state_dir("guards");
    let stub = serve_stub(FEED_V1, &[("/feed.txt.minisig", SIG_V1)]);
    let name = "ads";
    super::super::lists::compile_version(
        &dir,
        name,
        enclave_netpolicy::lists::ListFormat::Plain,
        "seed.test\n",
        false,
    )
    .expect("seed");
    let mut config = feed_config(&format!("http://{}/feed.txt", stub.addr));
    config.min_entries = Some(5);
    super::super::lists::set_feed(&dir, name, config).expect("attach");
    // One entry against a floor of five: kept, and reported as a
    // guard hold rather than a failure.
    let shrunk = refresh_one(&dir, name).expect("refreshes");
    assert!(shrunk.kept_last_good);
    assert!(shrunk.held);
    assert!(shrunk.error.as_deref().unwrap_or("").contains("floor"));
    // Wrong signature: kept, and a plain failure, not a hold.
    let poison = serve_stub(FEED_V2, &[("/feed.txt.minisig", SIG_V1)]);
    let mut config = feed_config(&format!("http://{}/feed.txt", poison.addr));
    config.min_entries = None;
    super::super::lists::set_feed(&dir, name, config).expect("repoint");
    let bad_sig = refresh_one(&dir, name).expect("refreshes");
    assert!(bad_sig.kept_last_good);
    assert!(!bad_sig.held);
    assert!(bad_sig.error.as_deref().unwrap_or("").contains("minisign"));
    // No version moved in either failure.
    let manifest = super::super::lists::read_manifest(&dir, name)
        .expect("reads")
        .expect("present");
    assert!(manifest
        .feed_state
        .expect("state")
        .last_good_version
        .is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn non_loopback_http_refuses() {
    let outcome = fetch_url(
        &feed_client().expect("client"),
        "http://203.0.113.9/feed.txt",
        None,
        None,
        1024,
    );
    assert!(outcome.is_err());
}
