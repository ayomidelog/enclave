use super::*;

pub(super) fn run_ceiling_show(socket: &Path, args: NetworkCeilingShowArgs) -> Result<()> {
    let ceiling = ceiling_get(socket, &args.project)?;
    if is_json() {
        return emit_json(ceiling);
    }
    println!("{}", serde_json::to_string_pretty(&ceiling)?);
    Ok(())
}

pub(super) fn run_ceiling_set(socket: &Path, args: NetworkCeilingSetArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "project.ceiling.set",
        json!({
            "project": args.project,
            "denied_presets": args.deny_preset,
            "deny_default_allow": args.deny_default_allow,
            "allow_domains": args.allow_domains,
            "allow_cidrs": args.allow_cidrs,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!("updated network ceiling for project {}", args.project);
    Ok(())
}

pub(super) fn run_ceiling_clear(socket: &Path, args: NetworkCeilingShowArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "project.ceiling.set",
        json!({
            "project": args.project,
            "denied_presets": [],
            "deny_default_allow": false,
            "allow_domains": [],
            "allow_cidrs": [],
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!("cleared network ceiling for project {}", args.project);
    Ok(())
}

pub(super) fn ceiling_get(socket: &Path, project: &str) -> Result<serde_json::Value> {
    send_managed(socket, "project.ceiling.get", json!({ "project": project }))
}
