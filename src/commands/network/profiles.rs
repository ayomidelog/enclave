use super::lists::lists_text;
use super::*;

pub(super) fn run_profiles_catalog(socket: &Path) -> Result<()> {
    let response = send_managed(socket, "network.profiles.catalog", json!({}))?;
    if is_json() {
        return emit_json(response);
    }
    let profiles = response
        .get("profiles")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    if profiles.is_empty() {
        println!("no profiles");
        return Ok(());
    }
    for profile in profiles {
        println!(
            "{} ({} lists){}",
            profile
                .get("name")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            profile
                .get("lists")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            profile
                .get("description")
                .and_then(|value| value.as_str())
                .filter(|description| !description.is_empty())
                .map(|description| format!(": {description}"))
                .unwrap_or_default(),
        );
    }
    Ok(())
}

pub(super) fn run_profiles_show(socket: &Path, args: NetworkProfilesShowArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.profiles.show",
        json!({ "name": args.name }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!("{}:", args.name);
    for list in response
        .get("lists")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default()
    {
        println!(
            "  {} {}",
            list.get("use")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            list.get("action")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
        );
    }
    Ok(())
}

pub(super) fn run_profiles_set(socket: &Path, args: NetworkProfilesSetArgs) -> Result<()> {
    let text = lists_text(args.file, args.text)?;
    let doc: serde_json::Value =
        serde_json::from_str(&text).with_context(|| "profile document must be JSON".to_string())?;
    let mut params = json!({ "name": args.name });
    if let Some(description) = doc.get("description") {
        params["description"] = description.clone();
    }
    if let Some(lists) = doc.get("lists") {
        params["lists"] = lists.clone();
    }
    let response = send_managed(socket, "network.profiles.write", params)?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "{}: profile set ({} lists)",
        args.name,
        response
            .get("lists")
            .and_then(|value| value.as_u64())
            .unwrap_or(0),
    );
    Ok(())
}

pub(super) fn run_profiles_delete(socket: &Path, args: NetworkProfilesDeleteArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.profiles.delete",
        json!({ "name": args.name }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!("{}: profile deleted", args.name);
    Ok(())
}
