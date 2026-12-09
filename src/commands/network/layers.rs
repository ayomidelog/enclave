use super::*;

pub(super) fn run_project_layer_show(
    socket: &Path,
    args: NetworkProjectLayerShowArgs,
) -> Result<()> {
    let response = send_managed(
        socket,
        "network.layers.project.show",
        json!({ "project": args.project }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    if response.is_null() {
        println!("no project layer governs {}", args.project);
        return Ok(());
    }
    println!(
        "project layer {} (generation {}):",
        args.project,
        response
            .get("generation")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
    );
    println!(
        "{}",
        serde_json::to_string_pretty(response.get("layer").unwrap_or(&response))?
    );
    Ok(())
}

pub(super) fn run_project_layer_set(socket: &Path, args: NetworkProjectLayerSetArgs) -> Result<()> {
    let content = std::fs::read_to_string(&args.file)
        .with_context(|| format!("failed to read {}", args.file.display()))?;
    let layer: serde_json::Value = serde_json::from_str(&content)
        .with_context(|| format!("failed to parse {} as JSON", args.file.display()))?;
    let response = send_managed(
        socket,
        "network.layers.project.set",
        json!({ "project": args.project, "layer": layer }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "project layer stored for {} (generation {})",
        args.project,
        response
            .get("generation")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
    );
    Ok(())
}

pub(super) fn run_project_layer_clear(
    socket: &Path,
    args: NetworkProjectLayerShowArgs,
) -> Result<()> {
    let response = send_managed(
        socket,
        "network.layers.project.clear",
        json!({ "project": args.project }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    if response
        .get("cleared")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        println!("project layer cleared for {}", args.project);
    } else {
        println!("no project layer governed {}", args.project);
    }
    Ok(())
}

pub(super) fn run_system_layer_show(socket: &Path) -> Result<()> {
    let response = send_managed(socket, "network.layers.system.show", json!({}))?;
    if is_json() {
        return emit_json(response);
    }
    if response.is_null() {
        println!("no system layer governs");
        return Ok(());
    }
    println!(
        "system layer (generation {}):",
        response
            .get("generation")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
    );
    println!(
        "{}",
        serde_json::to_string_pretty(response.get("layer").unwrap_or(&response))?
    );
    Ok(())
}

pub(super) fn run_system_layer_set(socket: &Path, args: NetworkSystemLayerSetArgs) -> Result<()> {
    let content = std::fs::read_to_string(&args.file)
        .with_context(|| format!("failed to read {}", args.file.display()))?;
    let layer: serde_json::Value = serde_json::from_str(&content)
        .with_context(|| format!("failed to parse {} as JSON", args.file.display()))?;
    let response = send_managed(
        socket,
        "network.layers.system.set",
        json!({ "layer": layer, "reason": args.reason, "approved_by": args.approved_by }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "system layer stored (generation {})",
        response
            .get("generation")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
    );
    Ok(())
}

pub(super) fn run_system_layer_clear(
    socket: &Path,
    args: NetworkSystemLayerClearArgs,
) -> Result<()> {
    let response = send_managed(
        socket,
        "network.layers.system.clear",
        json!({ "reason": args.reason, "approved_by": args.approved_by }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    if response
        .get("cleared")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        println!("system layer cleared");
    } else {
        println!("no system layer governed");
    }
    Ok(())
}
