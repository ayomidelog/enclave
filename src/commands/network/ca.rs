use super::*;

pub(super) fn run_ca_show(socket: &Path, args: NetworkCaShowArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.ca.show",
        json!({ "project": args.project }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let pem = response
        .get("certificate_pem")
        .and_then(|value| value.as_str())
        .unwrap_or_default();
    let sha256 = response
        .get("sha256")
        .and_then(|value| value.as_str())
        .unwrap_or("?");
    print!("{pem}");
    if !pem.ends_with('\n') {
        println!();
    }
    println!("sha256: {sha256}");
    Ok(())
}

pub(super) fn run_ca_init(socket: &Path, args: NetworkCaInitArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.ca.init",
        json!({ "project": args.project }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    if response
        .get("created")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        println!("provisioned interception CA for project {}", args.project);
    } else {
        println!(
            "interception CA already exists for project {}",
            args.project
        );
    }
    Ok(())
}

pub(super) fn run_ca_rotate(socket: &Path, args: NetworkCaInitArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.ca.rotate",
        json!({ "project": args.project }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "rotated interception CA for project {} ({} workspaces re-injected)",
        args.project,
        response
            .get("workspaces")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
    );
    Ok(())
}

pub(super) fn run_ca_status(socket: &Path, args: NetworkCaShowArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.ca.status",
        json!({ "project": args.project }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    if !response
        .get("provisioned")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        println!(
            "no interception CA provisioned for project {}",
            args.project
        );
        return Ok(());
    }
    println!(
        "CA for project {} ({}; {} days left; issuer {})",
        args.project,
        response
            .get("subject")
            .and_then(|v| v.as_str())
            .unwrap_or("?"),
        response
            .get("days_left")
            .and_then(|v| v.as_i64())
            .unwrap_or(0),
        if response
            .get("issuer_present")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            "present"
        } else {
            "absent"
        },
    );
    let attached = response
        .get("attached")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if attached.is_empty() {
        println!("attached: none");
    } else {
        println!("attached:");
        for entry in &attached {
            println!(
                "  {}/{}",
                entry.get("sandbox").and_then(|v| v.as_str()).unwrap_or("?"),
                entry
                    .get("workspace")
                    .and_then(|v| v.as_str())
                    .unwrap_or("?"),
            );
        }
    }
    Ok(())
}

pub(super) fn run_ca_attach(socket: &Path, args: NetworkCaAttachArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.ca.attach",
        json!({ "sandbox": args.sandbox, "workspace": args.workspace }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "attached {}/{} to project CA {}",
        args.sandbox,
        args.workspace,
        response
            .get("project")
            .and_then(|v| v.as_str())
            .unwrap_or("?"),
    );
    Ok(())
}

pub(super) fn run_ca_detach(socket: &Path, args: NetworkCaAttachArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.ca.detach",
        json!({ "sandbox": args.sandbox, "workspace": args.workspace }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    if response
        .get("detached")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        println!(
            "detached {}/{} from its project CA",
            args.sandbox, args.workspace
        );
    } else {
        println!("{}/{} was not attached", args.sandbox, args.workspace);
    }
    Ok(())
}
