use std::io::IsTerminal;
use std::sync::OnceLock;

use anyhow::{anyhow, Context};
use tracing_subscriber::prelude::*;
use tracing_subscriber::{fmt, reload, EnvFilter, Registry};

static FILTER: OnceLock<reload::Handle<EnvFilter, Registry>> = OnceLock::new();

pub fn init() {
    let _ = tracing_log::LogTracer::init();
    let filter = EnvFilter::try_from_env("ENCLAVE_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    let (filter, handle) = reload::Layer::new(filter);
    let requested = std::env::var("ENCLAVE_LOG_FORMAT").ok().or_else(arg_format);
    let json = match requested.as_deref() {
        Some("json") => true,
        Some("text") => false,
        _ => !std::io::stderr().is_terminal(),
    };

    if json {
        let subscriber = Registry::default()
            .with(filter)
            .with(
                fmt::layer()
                    .json()
                    .flatten_event(true)
                    .with_writer(std::io::stderr)
                    .with_target(true)
                    .with_thread_ids(false)
                    .with_span_events(fmt::format::FmtSpan::CLOSE)
                    .with_ansi(false),
            )
            .with(super::operation::OperationLogLayer);
        let _ = tracing::subscriber::set_global_default(subscriber);
        let _ = FILTER.set(handle);
    } else {
        let subscriber = Registry::default()
            .with(filter)
            .with(
                fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_target(true)
                    .with_thread_ids(false)
                    .with_span_events(fmt::format::FmtSpan::CLOSE)
                    .compact()
                    .with_ansi(false),
            )
            .with(super::operation::OperationLogLayer);
        let _ = tracing::subscriber::set_global_default(subscriber);
        let _ = FILTER.set(handle);
    }
}

/// Replace the runtime log filter.
pub fn set_filter(directive: &str) -> anyhow::Result<()> {
    let handle = FILTER
        .get()
        .ok_or_else(|| anyhow!("logging is not initialized"))?;
    let filter = EnvFilter::try_new(directive).context("invalid log filter")?;
    handle
        .reload(filter)
        .context("failed to reload the log filter")
}

fn arg_format() -> Option<String> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if let Some(value) = arg.strip_prefix("--log-format=") {
            return Some(value.to_string());
        }
        if arg == "--log-format" {
            return args.next();
        }
    }
    None
}
