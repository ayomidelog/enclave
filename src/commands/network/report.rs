use super::*;

pub(super) fn run_report(socket: &Path, args: NetworkReportArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.report",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "since": args.since,
            "format": "json",
            "top": args.top,
        }),
    )?;
    if is_json() || args.format == "json" {
        return emit_json(response);
    }
    print!("{}", render_report_csv(&response));
    Ok(())
}

/// Render a JSON report as CSV locally (the HTTP API serves CSV
/// natively; the managed client only speaks JSON envelopes).
pub(super) fn render_report_csv(response: &serde_json::Value) -> String {
    let cell = |value: &serde_json::Value| -> String {
        let text = value.as_str().unwrap_or("").to_string();
        if text.contains([',', '"', '\n']) {
            format!("\"{}\"", text.replace('"', "\"\""))
        } else {
            text
        }
    };
    let mut out = format!(
        "# window since={} records={}\nkind,name,count,allowed,denied,bytes_out,bytes_in\n",
        response
            .get("window")
            .and_then(|window| window.get("since"))
            .and_then(|since| since.as_str())
            .unwrap_or(""),
        response.get("total").and_then(|v| v.as_u64()).unwrap_or(0),
    );
    for name in response
        .get("top_names")
        .and_then(|names| names.as_array())
        .cloned()
        .unwrap_or_default()
    {
        out.push_str(&format!(
            "name,{},{},{},{},{},{}\n",
            cell(&name["name"]),
            name["count"].as_u64().unwrap_or(0),
            name["allowed"].as_u64().unwrap_or(0),
            name["denied"].as_u64().unwrap_or(0),
            name["bytes_out"].as_u64().unwrap_or(0),
            name["bytes_in"].as_u64().unwrap_or(0),
        ));
    }
    for rule in response
        .get("rules")
        .and_then(|rules| rules.as_array())
        .cloned()
        .unwrap_or_default()
    {
        out.push_str(&format!(
            "rule,{},{},,,,\n",
            cell(&rule["rule_id"]),
            rule["hits"].as_u64().unwrap_or(0),
        ));
    }
    out
}
