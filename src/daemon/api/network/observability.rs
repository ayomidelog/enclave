use super::*;

/// `GET /v1/network/stats`: the live forwarder counters from the
/// running `netd`, or `{running: false}` when it is down. Reads never
/// start the supervisor: a missing `netd` is a state, not an error.
pub(crate) fn stats() -> Result<Value, ApiError> {
    match crate::network::netd::stats_snapshot() {
        Ok(stats) => {
            let stats = serde_json::to_value(stats).map_err(|error| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("cannot render forwarder stats: {error}"),
                )
            })?;
            Ok(json!({ "running": true, "stats": stats }))
        }
        Err(_) => Ok(json!({ "running": false, "stats": Value::Null })),
    }
}

pub(crate) fn log(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let verdict = query
        .get("verdict")
        .map(String::as_str)
        .map(|raw| {
            decision_log::parse_verdict(raw)
                .map_err(|message| ApiError::new(ErrorCode::InvalidArgument, message))
        })
        .transpose()?;
    let entries = decision_log::read_recent(
        state_dir,
        query.get("sandbox").map(String::as_str),
        query.get("workspace").map(String::as_str),
        verdict,
        query
            .get("since_seq")
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0),
        query
            .get("limit")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(100),
    );
    let name = query.get("name").map(String::as_str);
    let since = query
        .get("since")
        .map(|raw| parse_window_since(raw))
        .transpose()?;
    let entries: Vec<Value> = entries
        .into_iter()
        .filter(|entry| {
            name.is_none_or(|pattern| decision_log::matches_name(entry.name.as_deref(), pattern))
        })
        .filter(|entry| {
            since.is_none_or(|cutoff| {
                chrono::DateTime::parse_from_rfc3339(&entry.ts)
                    .map(|ts| ts.to_utc() >= cutoff)
                    .unwrap_or(false)
            })
        })
        .map(|entry| serde_json::to_value(entry).unwrap_or(Value::Null))
        .collect();
    Ok(json!({ "entries": entries }))
}

/// `GET /v1/network/summary`: aggregates over the in-memory window.
///
/// Query: `workspace`, `top` (default 20). Rule hit counts are empty until
/// enforcement attributes rules; monitor records carry none.
pub(crate) fn summary(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let entries = decision_log::read_recent(
        state_dir,
        query.get("sandbox").map(String::as_str),
        query.get("workspace").map(String::as_str),
        None,
        0,
        usize::MAX,
    );
    let top = query
        .get("top")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(20)
        .clamp(1, 200);
    Ok(decision_log::summarize(&entries, top))
}

/// `GET /v1/network/report`: compliance aggregates over a window as
/// JSON (`since` duration like `7d`, RFC3339, or epoch; `format`
/// json; `sandbox`/`workspace`/`top` narrow). CSV rides the raw path
/// below (`report_csv`).
pub(crate) fn report(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let (since, entries) = report_window(state_dir, query)?;
    let top = query
        .get("top")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 500);
    let mut summary = decision_log::summarize(&entries, top);
    summary["window"] = json!({
        "since": since,
        "until": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "records": entries.len(),
    });
    if let Some(workspace) = query.get("workspace") {
        summary["workspace"] = json!(workspace);
    }
    if let Some(sandbox) = query.get("sandbox") {
        summary["sandbox"] = json!(sandbox);
    }
    Ok(summary)
}

/// The CSV twin: `kind,name,count,allowed,denied,bytes_out,bytes_in`
/// rows for names then rules, with a `# window` comment first.
pub(crate) fn report_csv(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Vec<u8>, ApiError> {
    let (since, entries) = report_window(state_dir, query)?;
    let top = query
        .get("top")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(usize::MAX)
        .clamp(1, 10_000);
    let summary = decision_log::summarize(&entries, top);
    let mut out = format!(
        "# window since={since} records={}\nkind,name,count,allowed,denied,bytes_out,bytes_in\n",
        entries.len(),
    );
    for name in summary["top_names"].as_array().cloned().unwrap_or_default() {
        out.push_str(&format!(
            "name,{},{},{},{},{},{}\n",
            csv_cell(name["name"].as_str().unwrap_or("")),
            name["count"].as_u64().unwrap_or(0),
            name["allowed"].as_u64().unwrap_or(0),
            name["denied"].as_u64().unwrap_or(0),
            name["bytes_out"].as_u64().unwrap_or(0),
            name["bytes_in"].as_u64().unwrap_or(0),
        ));
    }
    for rule in summary["rules"].as_array().cloned().unwrap_or_default() {
        out.push_str(&format!(
            "rule,{},{},,,,\n",
            csv_cell(rule["rule_id"].as_str().unwrap_or("")),
            rule["hits"].as_u64().unwrap_or(0),
        ));
    }
    Ok(out.into_bytes())
}

fn csv_cell(value: &str) -> String {
    if value.contains([',', '"', '\n']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

/// Read the report window: records at or after `since` (absent means
/// the whole retained window), newest first as stored.
fn report_window(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<(String, Vec<enclave_netd::record::DecisionRecord>), ApiError> {
    let since = match query.get("since") {
        None => String::new(),
        Some(raw) => parse_window_since(raw)?.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    };
    let entries = decision_log::read_recent(
        state_dir,
        query.get("sandbox").map(String::as_str),
        query.get("workspace").map(String::as_str),
        None,
        0,
        usize::MAX,
    );
    if since.is_empty() {
        return Ok((since, entries));
    }
    let cutoff = chrono::DateTime::parse_from_rfc3339(&since).map_err(|_| {
        ApiError::new(
            ErrorCode::Internal,
            "report window failed to parse".to_string(),
        )
    })?;
    let kept = entries
        .into_iter()
        .filter(|entry| {
            chrono::DateTime::parse_from_rfc3339(&entry.ts)
                .map(|ts| ts >= cutoff)
                .unwrap_or(false)
        })
        .collect();
    Ok((since, kept))
}

/// Parse a window bound: `7d`/`12h`/`30m`/`90s` durations back from
/// now, an RFC3339 timestamp, or epoch seconds.
fn parse_window_since(raw: &str) -> Result<chrono::DateTime<chrono::Utc>, ApiError> {
    decision_log::parse_window_since(raw)
        .map_err(|message| ApiError::new(ErrorCode::InvalidArgument, message))
}
