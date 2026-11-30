use std::io::IsTerminal;

use tracing_subscriber::prelude::*;
use tracing_subscriber::{fmt, EnvFilter, Registry};

pub fn init() {
    let _ = tracing_log::LogTracer::init();
    let filter = EnvFilter::try_from_env("ENCLAVE_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    let requested = std::env::var("ENCLAVE_LOG_FORMAT").ok();
    let json = requested.as_deref() == Some("json")
        || (requested.is_none() && !std::io::stderr().is_terminal());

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
    }
}
