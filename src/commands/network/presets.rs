use super::policy::render_rule;
use super::*;

pub(super) fn run_preset_list() -> Result<()> {
    let presets = enclave_netpolicy::preset::PRESETS;
    if is_json() {
        let entries: Vec<_> = presets
            .iter()
            .map(|preset| {
                json!({
                    "name": preset.name,
                    "version": preset.version,
                    "description": preset.description,
                })
            })
            .collect();
        return emit_json(json!(entries));
    }
    for preset in presets {
        println!(
            "{} v{} - {}",
            preset.name, preset.version, preset.description
        );
    }
    Ok(())
}

pub(super) fn run_preset_show(args: NetworkPresetShowArgs) -> Result<()> {
    let Some(preset) = enclave_netpolicy::preset::preset(&args.name) else {
        return Err(policy_error(format!("unknown preset '{}'", args.name)));
    };
    let bundle = (preset.bundle)();
    if is_json() {
        return emit_json(json!({
            "name": preset.name,
            "version": preset.version,
            "description": preset.description,
            "policy": bundle,
        }));
    }
    println!(
        "{} v{} - {}",
        preset.name, preset.version, preset.description
    );
    if let Some(layer) = bundle
        .layers
        .get(&enclave_netpolicy::policy::Layer::Workspace)
    {
        println!("default: {:?}", layer.default);
        for rule in &layer.rules {
            println!(
                "  {}",
                render_rule(&serde_json::to_value(rule).expect("rule json"))
            );
        }
    }
    Ok(())
}
