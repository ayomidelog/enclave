use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::cli::{RuntimeCommands, RuntimeInstallArgs, RuntimeRemoveArgs, RuntimeUpgradeArgs};

mod download;
mod install;
mod manifest;
mod paths;
mod signature;

use download::ReleaseSource;
use paths::RuntimePaths;

pub(crate) fn run(command: RuntimeCommands) -> Result<()> {
    match command {
        RuntimeCommands::Install(args) => install_command(args),
        RuntimeCommands::List(args) => list_command(args.prefix),
        RuntimeCommands::Use(args) => {
            use_command(&RuntimePaths::resolve(args.prefix), &args.version)
        }
        RuntimeCommands::Remove(args) => remove_command(args),
        RuntimeCommands::Verify(args) => verify_command(args.prefix),
        RuntimeCommands::Upgrade(args) => upgrade_command(args),
        RuntimeCommands::Path(args) => path_command(args.prefix),
    }
}

fn install_command(args: RuntimeInstallArgs) -> Result<()> {
    let paths = RuntimePaths::resolve(args.prefix.clone());
    let source = match args.from {
        Some(path) => ReleaseSource::Local {
            path,
            version: args.version.clone(),
        },
        None => ReleaseSource::GitHub {
            version: args.version.clone(),
            channel: args.channel.clone(),
        },
    };
    let installed = install::install(&paths, source, args.force)?;
    if crate::commands::is_json() {
        return crate::commands::emit_json(serde_json::json!({
            "version": installed.version,
            "path": installed.binary,
            "current": installed.current,
        }));
    }
    println!("installed enclave {}", installed.version);
    println!("binary: {}", installed.binary.display());
    if installed.current {
        println!("current: {}", installed.version);
    }
    Ok(())
}

fn list_command(prefix: Option<PathBuf>) -> Result<()> {
    let paths = RuntimePaths::resolve(prefix);
    let current = manifest::current_version(&paths);
    let versions = manifest::installed_versions(&paths)?;
    if crate::commands::is_json() {
        return crate::commands::emit_json(serde_json::json!({
            "prefix": paths.prefix,
            "current": current,
            "versions": versions.iter().map(|version| serde_json::json!({
                "version": version,
                "current": current.as_deref() == Some(version.as_str()),
            })).collect::<Vec<_>>(),
        }));
    }
    if versions.is_empty() {
        println!("no runtimes installed under {}", paths.prefix.display());
        return Ok(());
    }
    for version in versions {
        let marker = if current.as_deref() == Some(version.as_str()) {
            " (current)"
        } else {
            ""
        };
        println!("{version}{marker}");
    }
    Ok(())
}

fn use_command(paths: &RuntimePaths, version: &str) -> Result<()> {
    manifest::set_current(paths, version)?;
    if crate::commands::is_json() {
        return crate::commands::emit_json(serde_json::json!({
            "version": version,
            "path": paths.version_binary(version),
        }));
    }
    println!("using enclave {version}");
    Ok(())
}

fn remove_command(args: RuntimeRemoveArgs) -> Result<()> {
    let paths = RuntimePaths::resolve(args.prefix);
    manifest::remove(&paths, &args.version, args.force)?;
    if crate::commands::is_json() {
        return crate::commands::emit_json(serde_json::json!({
            "version": args.version,
            "removed": true,
        }));
    }
    println!("removed enclave {}", args.version);
    Ok(())
}

fn verify_command(prefix: Option<PathBuf>) -> Result<()> {
    let paths = RuntimePaths::resolve(prefix);
    let report = manifest::verify(&paths)?;
    if crate::commands::is_json() {
        return crate::commands::emit_json(serde_json::to_value(report)?);
    }
    if report.versions.is_empty() {
        println!("no runtimes installed under {}", paths.prefix.display());
        return Ok(());
    }
    for version in report.versions {
        println!(
            "{}: {}",
            version.version,
            if version.ok { "ok" } else { "failed" }
        );
        if let Some(error) = version.error {
            println!("  {error}");
        }
    }
    if !report.ok {
        anyhow::bail!("runtime verification failed");
    }
    Ok(())
}

fn upgrade_command(args: RuntimeUpgradeArgs) -> Result<()> {
    let paths = RuntimePaths::resolve(args.prefix.clone());
    let latest = download::latest_version(&args.channel)?;
    let current = manifest::current_version(&paths);
    if args.dry_run {
        if crate::commands::is_json() {
            return crate::commands::emit_json(serde_json::json!({
                "current": current,
                "latest": latest,
                "upgrade": current.as_deref() != Some(latest.as_str()),
            }));
        }
        println!("current: {}", current.as_deref().unwrap_or("none"));
        println!("latest: {latest}");
        return Ok(());
    }
    let installed = install::install(
        &paths,
        ReleaseSource::GitHub {
            version: Some(latest.clone()),
            channel: args.channel,
        },
        true,
    )?;
    if crate::commands::is_json() {
        return crate::commands::emit_json(serde_json::json!({
            "version": installed.version,
            "path": installed.binary,
            "upgraded": true,
        }));
    }
    println!("installed enclave {}", installed.version);
    Ok(())
}

fn path_command(prefix: Option<PathBuf>) -> Result<()> {
    let paths = RuntimePaths::resolve(prefix);
    let Some(version) = manifest::current_version(&paths) else {
        anyhow::bail!("no current runtime; run `enclave runtime install` first");
    };
    let binary = paths.version_binary(&version);
    if crate::commands::is_json() {
        return crate::commands::emit_json(serde_json::json!({
            "version": version,
            "path": binary,
        }));
    }
    println!("{}", binary.display());
    Ok(())
}

pub(crate) fn default_prefix() -> PathBuf {
    std::env::var_os("ENCLAVE_RUNTIME_PREFIX")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| Path::new(&home).join(".enclave")))
        .unwrap_or_else(|| PathBuf::from("/usr/local/lib/enclave"))
}

pub(crate) fn ensure_prefix(paths: &RuntimePaths) -> Result<()> {
    std::fs::create_dir_all(&paths.versions)
        .with_context(|| format!("failed to create {}", paths.versions.display()))
}

#[cfg(test)]
#[path = "../../tests/src/runtime/mod.rs"]
mod tests;
