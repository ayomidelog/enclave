use super::*;

pub(super) fn run_validate(args: NetworkValidateArgs) -> Result<()> {
    let (bundle, _provenance) = parse_policy_file(&args.file)?;
    match compile_bundle(bundle) {
        Ok(compiled) => {
            let warnings: Vec<_> = compiled
                .report
                .diagnostics
                .iter()
                .filter(|diagnostic| {
                    diagnostic.severity == enclave_netpolicy::compiler::Severity::Warning
                })
                .collect();
            if is_json() {
                return emit_json(json!({
                    "valid": true,
                    "file": args.file,
                    "digest": compiled.report.digest,
                    "report": compiled.report,
                }));
            }
            println!(
                "{} is valid (digest {})",
                args.file.display(),
                short_digest(&compiled.report.digest)
            );
            for warning in warnings {
                println!("warning [{}]: {}", warning.code, warning.message);
            }
            Ok(())
        }
        Err(error) => {
            if is_json() {
                emit_json(json!({
                    "valid": false,
                    "file": args.file,
                    "error": error.to_string(),
                }))?;
                std::process::exit(2);
            }
            Err(policy_error(error.to_string()))
        }
    }
}

pub(super) fn run_explain(socket: &Path, args: NetworkExplainArgs) -> Result<()> {
    if let Some(file) = args.file.as_ref() {
        return run_explain_file(file, &args);
    }
    let [sandbox, workspace, target] = args.parts.as_slice() else {
        return Err(policy_error(
            "explain needs sandbox, workspace, and target (or --file with a target)".to_string(),
        ));
    };
    let response = send_managed(
        socket,
        "workspace.network.explain",
        json!({
            "sandbox": sandbox,
            "workspace": workspace,
            "target": target,
            "method": args.method,
            "port": args.port,
            "ip": args.ip,
            "tier": args.tier,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let decision: Decision = serde_json::from_value(
        response
            .get("decision")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    )
    .with_context(|| "daemon returned an undecodable decision")?;
    print!("{}", render_decision_text(&decision));
    Ok(())
}

pub(super) fn run_explain_file(file: &Path, args: &NetworkExplainArgs) -> Result<()> {
    let [target] = args.parts.as_slice() else {
        return Err(policy_error(
            "explain --file takes exactly one target".to_string(),
        ));
    };
    let (bundle, _provenance) = parse_policy_file(file)?;
    let compiled = compile_bundle(bundle).map_err(|error| policy_error(error.to_string()))?;
    let ctx = request_ctx(
        target,
        args.method.as_deref(),
        args.port,
        args.ip,
        args.tier.as_deref(),
    )
    .map_err(|error| policy_error(error.to_string()))?;
    let lists = EmptyLists;
    let decision = decide(&compiled.policy, &ctx, &lists);
    if is_json() {
        return emit_json(json!({
            "decision": decision,
            "digest": compiled.report.digest,
        }));
    }
    let rendered = render_decision_text(&decision);
    print!("{rendered}");
    Ok(())
}

pub(super) fn parse_policy_file(
    path: &Path,
) -> Result<(
    RawPolicyBundle,
    Option<enclave_netpolicy::policy_file::PresetProvenance>,
)> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("toml") => {
            let file: enclave_netpolicy::policy_file::RawPolicyFile = toml::from_str(&content)
                .with_context(|| format!("failed to parse {} as TOML", path.display()))?;
            file.into_bundle()
                .map_err(|error| policy_error(format!("{}: {error}", path.display())))
        }
        Some("json") => {
            let bundle = serde_json::from_str(&content)
                .with_context(|| format!("failed to parse {} as JSON", path.display()))?;
            Ok((bundle, None))
        }
        other => Err(policy_error(format!(
            "unsupported policy file extension {other:?}; use .toml or .json"
        ))),
    }
}

pub(super) fn compile_bundle(bundle: RawPolicyBundle) -> Result<CompiledPolicy, String> {
    compile(bundle, AdminFlags::default()).map_err(|error| error.to_string())
}

pub(super) fn render_decision_text(decision: &Decision) -> String {
    let mut out = String::new();
    let verdict = match decision.verdict {
        Verdict::Allow => "allow",
        Verdict::Deny => "deny",
    };
    let tier = match decision.tier {
        Tier::T1 => "T1",
        Tier::T2 => "T2",
        Tier::T3 => "T3",
        Tier::T4 => "T4",
    };
    let layer = decision
        .terminal
        .layer
        .map(|layer| format!(" [{layer:?}]"))
        .unwrap_or_default()
        .to_lowercase();
    out.push_str(&format!(
        "{verdict} ({tier}) rule '{}'{layer}\n",
        decision.terminal.rule_id
    ));
    for step in &decision.path {
        out.push_str(&format!("  {}: {}\n", step.step, step.result));
    }
    for note in &decision.notes {
        out.push_str(&format!("  note: {note}\n"));
    }
    out
}
