//! Feed manager: fetch list sources on a schedule with
//! trust and guards, keeping last-good on every failure.
//!
//! Each refresh: conditional GET (ETag/Last-Modified), size cap,
//! digest pin and/or minisign verification, strict-or-lenient parse,
//! shrink/growth guards against last-good, then compile, channel
//! move, prune, and state persist. Any step failing keeps last-good
//! and records the outcome; failures never widen enforcement and
//! never touch the installed snapshots.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};

use super::lists::{self, FeedConfig, FeedOutcome, FeedState, ListManifest};

/// Scheduler tick: due feeds are those past `refresh_secs` plus their
/// hash-spread jitter.
const SCHEDULER_TICK_SECS: u64 = 60;
/// Minimum refresh interval: feeds must not hammer upstreams.
const MIN_REFRESH_SECS: u64 = 60;
/// Kept versions besides channel targets.
const PRUNE_KEEP: usize = 5;
/// Feed outcome history cap per list.
const HISTORY_CAP: usize = 20;
/// Fetch attempts per refresh (initial + retries).
const FETCH_ATTEMPTS: u32 = 3;

/// One refresh attempt's result.
#[derive(Debug, Clone)]
pub struct RefreshOutcome {
    /// New version when the feed changed and passed guards.
    pub version: Option<String>,
    pub entries: usize,
    pub kept_last_good: bool,
    /// The shrink/growth guards held an otherwise valid fetch.
    pub held: bool,
    pub error: Option<String>,
}

/// A guard hold, distinct from a fetch failure: the content arrived
/// fine but shrank below the floor or grew past the ratio, so
/// last-good stays installed and the hold is reported as its own
/// outcome rather than an error.
#[derive(Debug)]
struct GuardHold(String);

impl std::fmt::Display for GuardHold {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for GuardHold {}

/// Validate a feed config before storing it. Fails closed on
/// nonsense rather than scheduling a broken feed.
pub fn validate_feed_config(config: &FeedConfig) -> Result<()> {
    let url = parse_feed_url(&config.url)?;
    if url.scheme() != "https" && !loopback_url(&url) {
        anyhow::bail!("feed URL must be https (plain http is loopback-only)");
    }
    if config.channel.is_empty() || config.channel.len() > 64 {
        anyhow::bail!("invalid feed channel");
    }
    if config.refresh_secs < MIN_REFRESH_SECS {
        anyhow::bail!("feed refresh must be at least {MIN_REFRESH_SECS}s");
    }
    if !(1.0..=1000.0).contains(&config.max_growth_ratio) {
        anyhow::bail!("feed max_growth_ratio must sit in 1.0..=1000.0");
    }
    if config.max_bytes < 1024 {
        anyhow::bail!("feed max_bytes must be at least 1 KiB");
    }
    if let Some(digest) = config.digest.as_deref() {
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            anyhow::bail!("feed digest must be 64 hex characters");
        }
    }
    if let Some(key) = config.minisign_key.as_deref() {
        minisign_key_b64(key)
            .ok_or_else(|| anyhow::anyhow!("feed minisign_key is not parseable"))?;
    }
    Ok(())
}

fn parse_feed_url(raw: &str) -> Result<reqwest::Url> {
    reqwest::Url::parse(raw).with_context(|| format!("feed URL does not parse: '{raw}'"))
}

fn loopback_url(url: &reqwest::Url) -> bool {
    match url.host_str().unwrap_or("").to_ascii_lowercase().as_str() {
        "localhost" => true,
        host => host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|addr| addr.is_loopback()),
    }
}

fn minisign_key_b64(text: &str) -> Option<String> {
    let last = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .last()?;
    if last.len() != 56
        || !last
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
    {
        return None;
    }
    Some(last.to_string())
}

/// Refresh one list's feed now, synchronously. Returns the outcome;
/// `Err` only when the list itself is unreadable (misuse), while feed
/// failures land in the outcome and keep last-good. Serialized per
/// list: concurrent scheduler and manual refreshes must not interleave
/// version assignment.
pub fn refresh_one(state_dir: &Path, name: &str) -> Result<RefreshOutcome> {
    if !lists::valid_name(name) {
        anyhow::bail!("invalid list name '{name}'");
    }
    let guard = lists::list_dir(state_dir, name).join("refresh.lock");
    crate::fsutil::with_file_lock(&guard, || refresh_locked(state_dir, name))
}

fn refresh_locked(state_dir: &Path, name: &str) -> Result<RefreshOutcome> {
    let manifest = lists::read_manifest(state_dir, name)?
        .ok_or_else(|| anyhow::anyhow!("unknown list '{name}'"))?;
    let config = manifest
        .feed
        .clone()
        .ok_or_else(|| anyhow::anyhow!("list '{name}' is not feed-backed"))?;
    let outcome = refresh_inner(state_dir, &manifest, &config);
    persist_outcome(state_dir, name, outcome)
}

fn persist_outcome(
    state_dir: &Path,
    name: &str,
    outcome: RefreshAttempt,
) -> Result<RefreshOutcome> {
    let mut manifest = lists::read_manifest(state_dir, name)?
        .ok_or_else(|| anyhow::anyhow!("unknown list '{name}'"))?;
    let mut state = manifest.feed_state.clone().unwrap_or_default();
    state.last_checked = Some(now_rfc3339());
    let public = match &outcome {
        RefreshAttempt::NotModified { .. } => RefreshOutcome {
            version: None,
            entries: state
                .last_good_version
                .as_deref()
                .and_then(|version| manifest.versions.get(version))
                .map(|record| record.entries)
                .unwrap_or(0),
            kept_last_good: true,
            held: false,
            error: None,
        },
        RefreshAttempt::Accepted {
            version, entries, ..
        } => {
            state.last_good_version = Some(version.clone());
            state.consecutive_failures = 0;
            RefreshOutcome {
                version: Some(version.clone()),
                entries: *entries,
                kept_last_good: false,
                held: false,
                error: None,
            }
        }
        RefreshAttempt::Held { reason } => RefreshOutcome {
            version: None,
            entries: 0,
            kept_last_good: true,
            held: true,
            error: Some(reason.clone()),
        },
        RefreshAttempt::Failed { error } => {
            state.consecutive_failures += 1;
            RefreshOutcome {
                version: None,
                entries: 0,
                kept_last_good: true,
                held: false,
                error: Some(error.clone()),
            }
        }
    };
    // Conditional headers refresh on every successful contact; a
    // response without them keeps the previous pair.
    match outcome {
        RefreshAttempt::NotModified {
            etag,
            last_modified,
        }
        | RefreshAttempt::Accepted {
            etag,
            last_modified,
            ..
        } => {
            if etag.is_some() {
                state.etag = etag;
            }
            if last_modified.is_some() {
                state.last_modified = last_modified;
            }
        }
        RefreshAttempt::Held { .. } | RefreshAttempt::Failed { .. } => {}
    }
    push_history(&mut state, &public);
    manifest.feed_state = Some(state);
    lists::write_manifest(state_dir, &manifest)?;
    Ok(public)
}

fn push_history(state: &mut super::lists::FeedState, outcome: &RefreshOutcome) {
    state.history.insert(
        0,
        FeedOutcome {
            at: now_rfc3339(),
            ok: outcome.error.is_none(),
            version: outcome.version.clone(),
            entries: outcome.entries,
            error: outcome.error.clone(),
        },
    );
    state.history.truncate(HISTORY_CAP);
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

enum RefreshAttempt {
    NotModified {
        etag: Option<String>,
        last_modified: Option<String>,
    },
    Accepted {
        version: String,
        entries: usize,
        etag: Option<String>,
        last_modified: Option<String>,
    },
    Held {
        reason: String,
    },
    Failed {
        error: String,
    },
}

fn refresh_inner(state_dir: &Path, manifest: &ListManifest, config: &FeedConfig) -> RefreshAttempt {
    let outcome = refresh_fetch(state_dir, manifest, config);
    match outcome {
        Ok(attempt) => attempt,
        Err(error) => match error.downcast_ref::<GuardHold>() {
            Some(held) => RefreshAttempt::Held {
                reason: held.0.clone(),
            },
            None => RefreshAttempt::Failed {
                error: format!("{error:#}"),
            },
        },
    }
}

fn refresh_fetch(
    state_dir: &Path,
    manifest: &ListManifest,
    config: &FeedConfig,
) -> Result<RefreshAttempt> {
    let name = &manifest.name;
    let state = manifest.feed_state.clone().unwrap_or_default();
    let client = feed_client()?;
    let fetched = fetch_url(
        &client,
        &config.url,
        state.etag.as_deref(),
        state.last_modified.as_deref(),
        config.max_bytes,
    )?;
    if fetched.body.is_none() {
        return Ok(RefreshAttempt::NotModified {
            etag: fetched.etag,
            last_modified: fetched.last_modified,
        });
    }
    let body = fetched.body.expect("checked above");
    if let Some(pin) = config.digest.as_deref() {
        if hex_digest(&body) != pin.to_ascii_lowercase() {
            anyhow::bail!("digest mismatch");
        }
    }
    if config.minisign_key.is_some() {
        let sig_url = format!("{}.minisig", config.url.trim_end_matches('/'));
        let sig = fetch_url(&client, &sig_url, None, None, 1024 * 1024)?
            .body
            .ok_or_else(|| anyhow::anyhow!("missing signature at '{sig_url}'"))?;
        verify_minisign(config.minisign_key.as_deref().unwrap_or(""), &sig, &body)?;
    }
    let text = String::from_utf8_lossy(&body);
    let parsed = enclave_netpolicy::lists::parse::parse(config.format, &text, config.strict)
        .map_err(|error| anyhow::anyhow!("feed failed to parse: {error}"))?;
    let entries = parsed.entries.len();
    if entries == 0 {
        anyhow::bail!("feed parsed to zero entries");
    }
    if let Some(floor) = config.min_entries {
        if entries < floor {
            return Err(anyhow::Error::new(GuardHold(format!(
                "feed shrank to {entries} entries (floor {floor})"
            ))));
        }
    }
    if hex_digest(&body)
        == state
            .last_good_version
            .as_deref()
            .and_then(|version| manifest.versions.get(version))
            .map(|record| record.digest.as_str())
            .unwrap_or_default()
    {
        return Ok(RefreshAttempt::NotModified {
            etag: fetched.etag,
            last_modified: fetched.last_modified,
        });
    }
    if let Some(last) = state
        .last_good_version
        .as_deref()
        .and_then(|version| manifest.versions.get(version))
    {
        let ceiling = (last.entries as f64 * config.max_growth_ratio).ceil() as usize;
        if entries > ceiling.max(1) {
            return Err(anyhow::Error::new(GuardHold(format!(
                "feed grew to {entries} entries (last good {}, ratio {})",
                last.entries, config.max_growth_ratio
            ))));
        }
    }
    let record = lists::store_compiled(
        state_dir,
        name,
        config.format,
        &parsed,
        &String::from_utf8_lossy(&body),
    )?;
    lists::set_channel(state_dir, name, &config.channel, &record.version)?;
    match lists::prune_versions(state_dir, name, PRUNE_KEEP) {
        Ok(dropped) if !dropped.is_empty() => {
            // The gate's snapshot store and issuer union must forget the
            // pruned versions too, or they grow without bound and keep
            // pruned hosts in CA name constraints forever.
            crate::network::netd::remove_snapshots(name, &dropped);
        }
        Ok(_) => {}
        Err(error) => {
            tracing::warn!("feed '{name}' prune failed: {error:#}");
        }
    }
    Ok(RefreshAttempt::Accepted {
        version: record.version,
        entries,
        etag: fetched.etag,
        last_modified: fetched.last_modified,
    })
}

struct Fetched {
    body: Option<Vec<u8>>,
    etag: Option<String>,
    last_modified: Option<String>,
}

fn feed_client() -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            let url = attempt.url();
            if url.scheme() == "https" || (url.scheme() == "http" && loopback_url(url)) {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .user_agent("enclave-feed/1.0")
        .build()
        .context("failed to build feed client")
}

fn fetch_url(
    client: &reqwest::blocking::Client,
    url: &str,
    etag: Option<&str>,
    last_modified: Option<&str>,
    max_bytes: u64,
) -> Result<Fetched> {
    let parsed = parse_feed_url(url)?;
    if parsed.scheme() != "https" && !loopback_url(&parsed) {
        anyhow::bail!("refusing non-https feed URL '{url}'");
    }
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let mut request = client.get(url);
        if let Some(tag) = etag {
            request = request.header(reqwest::header::IF_NONE_MATCH, tag);
        }
        if let Some(stamp) = last_modified {
            request = request.header(reqwest::header::IF_MODIFIED_SINCE, stamp);
        }
        match request.send() {
            Ok(response) if response.status() == reqwest::StatusCode::NOT_MODIFIED => {
                return Ok(Fetched {
                    body: None,
                    etag: header_value(&response, reqwest::header::ETAG),
                    last_modified: header_value(&response, reqwest::header::LAST_MODIFIED),
                });
            }
            Ok(response) => {
                if response.status().is_redirection() {
                    anyhow::bail!("feed '{url}' redirects outside https/loopback; refusing");
                }
                // 429/5xx are transient like transport errors: the retry
                // loop exists for them too, not just connect failures.
                let retryable_status = response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS
                    || response.status().is_server_error();
                let response = match response.error_for_status() {
                    Ok(response) => response,
                    Err(error) if retryable_status && attempt < FETCH_ATTEMPTS => {
                        std::thread::sleep(Duration::from_secs(2u64.pow(attempt)));
                        tracing::warn!(
                            "feed '{url}' attempt {attempt} failed: {error:#}; retrying"
                        );
                        continue;
                    }
                    Err(error) => {
                        return Err(error)
                            .with_context(|| format!("feed '{url}' answered an error status"));
                    }
                };
                let etag = header_value(&response, reqwest::header::ETAG);
                let last_modified = header_value(&response, reqwest::header::LAST_MODIFIED);
                let mut body = Vec::new();
                let mut stream = response;
                let mut chunk = [0u8; 64 * 1024];
                use std::io::Read;
                let mut read_error: Option<std::io::Error> = None;
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            body.extend_from_slice(&chunk[..n]);
                            if body.len() as u64 > max_bytes {
                                anyhow::bail!("feed '{url}' exceeds its {max_bytes}-byte cap");
                            }
                        }
                        Err(error) => {
                            read_error = Some(error);
                            break;
                        }
                    }
                }
                if let Some(error) = read_error {
                    if attempt < FETCH_ATTEMPTS {
                        std::thread::sleep(Duration::from_secs(2u64.pow(attempt)));
                        tracing::warn!(
                            "feed '{url}' attempt {attempt} body read failed: {error}; retrying"
                        );
                        continue;
                    }
                    anyhow::bail!("feed '{url}' body read failed: {error}");
                }
                return Ok(Fetched {
                    body: Some(body),
                    etag,
                    last_modified,
                });
            }
            Err(error) if attempt < FETCH_ATTEMPTS => {
                std::thread::sleep(Duration::from_secs(2u64.pow(attempt)));
                tracing::warn!("feed '{url}' attempt {attempt} failed: {error:#}; retrying");
            }
            Err(error) => {
                anyhow::bail!("feed '{url}' unreachable after {attempt} attempts: {error:#}");
            }
        }
    }
}

fn header_value(
    response: &reqwest::blocking::Response,
    name: reqwest::header::HeaderName,
) -> Option<String> {
    response
        .headers()
        .get(name)?
        .to_str()
        .ok()
        .map(str::to_string)
}

fn verify_minisign(key_text: &str, sig_text: &[u8], body: &[u8]) -> Result<()> {
    let key_b64 = minisign_key_b64(key_text).ok_or_else(|| anyhow::anyhow!("bad minisign key"))?;
    let key = minisign_verify::PublicKey::from_base64(&key_b64)
        .map_err(|error| anyhow::anyhow!("bad minisign key: {error}"))?;
    let text =
        std::str::from_utf8(sig_text).map_err(|_| anyhow::anyhow!("bad minisig encoding"))?;
    let signature = minisign_verify::Signature::decode(text)
        .map_err(|error| anyhow::anyhow!("bad minisig: {error}"))?;
    key.verify(body, &signature, false)
        .map_err(|error| anyhow::anyhow!("minisign verification failed: {error}"))?;
    Ok(())
}

fn hex_digest(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// Refresh every due feed-backed list. Due means past
/// `refresh_secs` plus a hash-spread 0–10% jitter band, so fleets of
/// daemons do not herd on upstreams. Failures warn per list and keep
/// last-good; this never fails as a whole.
pub fn refresh_due(
    state_dir: &Path,
    on_move: &dyn Fn(&str, &str),
) -> Vec<(String, RefreshOutcome)> {
    let mut outcomes = Vec::new();
    let Ok(entries) = std::fs::read_dir(lists::lists_dir(state_dir)) else {
        return outcomes;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !lists::valid_name(&name) {
            continue;
        }
        let manifest = match lists::read_manifest(state_dir, &name) {
            Ok(Some(manifest)) => manifest,
            Ok(None) => continue,
            Err(error) => {
                tracing::warn!("feed '{name}' manifest unreadable, skipping refresh: {error:#}");
                continue;
            }
        };
        let Some(config) = manifest.feed.clone() else {
            continue;
        };
        if !feed_due(&name, &config, manifest.feed_state.as_ref()) {
            continue;
        }
        match refresh_one(state_dir, &name) {
            Ok(outcome) => {
                if let Some(error) = outcome.error.as_deref() {
                    tracing::warn!("feed '{name}' refresh kept last-good: {error}");
                }
                if outcome.version.is_some() {
                    on_move(&name, &config.channel);
                }
                outcomes.push((name, outcome));
            }
            Err(error) => {
                tracing::warn!("feed '{name}' refresh failed: {error:#}");
            }
        }
    }
    outcomes
}

fn feed_due(name: &str, config: &FeedConfig, state: Option<&FeedState>) -> bool {
    let Some(checked) = state.and_then(|state| state.last_checked.as_deref()) else {
        return true;
    };
    let checked_unix = chrono::DateTime::parse_from_rfc3339(checked)
        .map(|when| when.timestamp().max(0) as u64)
        .unwrap_or(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(u64::MAX);
    // Hash-spread 0–10% delay band on top of the interval.
    let mut hash: u64 = 14_695_981_039_346_656_037;
    for byte in name.bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    let jitter = config.refresh_secs / 10 * (hash % 11) / 10;
    now.saturating_sub(checked_unix) >= config.refresh_secs + jitter
}

/// Spawn the feed scheduler: every tick, refresh due feeds until
/// shutdown. Jitter spreads fleets; each list refreshes alone so one
/// slow upstream never stalls the rest.
/// Fired with (list, channel) whenever a refresh moves a channel.
pub type ChannelMoveCallback = Arc<dyn Fn(&str, &str) + Send + Sync>;

pub fn spawn_scheduler(
    state_dir: PathBuf,
    shutdown: Arc<AtomicBool>,
    on_move: ChannelMoveCallback,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("feed-scheduler".to_string())
        .spawn(move || {
            while !shutdown.load(Ordering::Relaxed) {
                refresh_due(&state_dir, &|name, channel| on_move(name, channel));
                for _ in 0..SCHEDULER_TICK_SECS {
                    if shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        })
        .expect("spawn feed scheduler")
}

#[cfg(test)]
#[path = "../../tests/src/network/lists_feed.rs"]
mod tests;
