use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::sync::OnceLock;

use anyhow::{anyhow, Context};
use chrono::{SecondsFormat, Utc};
use tracing_subscriber::prelude::*;
use tracing_subscriber::{fmt, reload, EnvFilter, Registry};

static FILTER: OnceLock<reload::Handle<EnvFilter, Registry>> = OnceLock::new();

#[derive(Default)]
struct Fields {
    message: Option<String>,
    fields: BTreeMap<String, String>,
}

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}").trim_matches('"').to_string());
        } else {
            self.fields
                .insert(field.name().to_string(), format!("{value:?}"));
        }
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        } else {
            self.fields
                .insert(field.name().to_string(), value.to_string());
        }
    }
    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }
    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }
    fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }
}

#[derive(Clone, Copy, Default)]
struct FixedJsonFormatter;

impl<S, N> tracing_subscriber::fmt::FormatEvent<S, N> for FixedJsonFormatter
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    N: for<'a> tracing_subscriber::fmt::FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &tracing_subscriber::fmt::FmtContext<'_, S, N>,
        mut writer: tracing_subscriber::fmt::format::Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let metadata = event.metadata();
        let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let level = metadata.level().to_string();
        let target = metadata.target().to_string();
        let message = fields.message.unwrap_or_default();

        let mut object = serde_json::Map::new();
        object.insert("ts".to_string(), serde_json::Value::String(ts));
        object.insert("level".to_string(), serde_json::Value::String(level));
        object.insert("target".to_string(), serde_json::Value::String(target));
        object.insert("msg".to_string(), serde_json::Value::String(message));
        if let Some(value) = crate::operation::current() {
            object.insert("operation_id".to_string(), serde_json::Value::String(value));
        }
        object.insert(
            "project".to_string(),
            serde_json::Value::String(crate::project::current()),
        );
        if let Some(value) = crate::operation::sandbox() {
            object.insert("sandbox".to_string(), serde_json::Value::String(value));
        }
        if let Some(value) = crate::operation::workspace() {
            object.insert("workspace".to_string(), serde_json::Value::String(value));
        }
        if let Some(value) = crate::operation::actor() {
            object.insert("actor_uid".to_string(), serde_json::json!(value));
        }
        for (key, value) in fields.fields {
            if !object.contains_key(&key) {
                object.insert(key, serde_json::Value::String(value));
            }
        }
        let serialized = serde_json::to_string(&object).unwrap_or_else(|_| "{}".to_string());
        writeln!(writer, "{serialized}")
    }
}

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
                    .event_format(FixedJsonFormatter)
                    .with_writer(std::io::stderr)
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
