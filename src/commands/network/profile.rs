use super::*;

pub(super) fn run_profile_save(socket: &Path, args: NetworkProfileSaveArgs) -> Result<()> {
    let policy: Option<serde_json::Value> = match args.file.as_ref() {
        Some(file) => {
            let content = std::fs::read_to_string(file)
                .with_context(|| format!("failed to read {}", file.display()))?;
            Some(
                match file.extension().and_then(|extension| extension.to_str()) {
                    Some("toml") => {
                        let parsed: toml::Value = toml::from_str(&content).with_context(|| {
                            format!("failed to parse {} as TOML", file.display())
                        })?;
                        serde_json::to_value(parsed)?
                    }
                    _ => serde_json::from_str(&content)
                        .with_context(|| format!("failed to parse {} as JSON", file.display()))?,
                },
            )
        }
        None => None,
    };
    // Without a file the daemon snapshots the live document.
    let mut params = json!({
        "sandbox": args.sandbox,
        "workspace": args.workspace,
        "profile": args.name,
    });
    if let Some(policy) = policy {
        params["policy"] = policy;
    }
    let response = send_managed(socket, "workspace.network.profile.save", params)?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "saved profile {} for {}/{}",
        args.name, args.sandbox, args.workspace
    );
    Ok(())
}

pub(super) fn run_profile_use(socket: &Path, args: NetworkProfileUseArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "workspace.network.profile.use",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "profile": args.name,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "switched {}/{} to profile {} (generation {})",
        args.sandbox,
        args.workspace,
        args.name,
        response
            .get("generation")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
    );
    Ok(())
}
