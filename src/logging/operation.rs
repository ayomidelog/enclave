use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};

use chrono::{SecondsFormat, Utc};
use serde::Serialize;
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

const MAX_OPERATIONS: usize = 256;
const MAX_LINES: usize = 512;
const MAX_OPERATION_BYTES: usize = 64 * 1024;
const MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;
const MAX_MESSAGE_BYTES: usize = 2048;
const MAX_FIELD_BYTES: usize = 512;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct LogLine {
    pub at: String,
    pub level: String,
    pub target: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
}

#[derive(Default)]
struct OperationLog {
    lines: VecDeque<LogLine>,
    bytes: usize,
}

#[derive(Default)]
struct Store {
    operations: HashMap<String, OperationLog>,
    order: VecDeque<String>,
    bytes: usize,
}

fn store() -> &'static Mutex<Store> {
    static STORE: OnceLock<Mutex<Store>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(Store::default()))
}

pub(crate) fn get(id: &str) -> Vec<LogLine> {
    store()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .operations
        .get(id)
        .map(|log| log.lines.iter().cloned().collect())
        .unwrap_or_default()
}

pub(crate) struct OperationLogLayer;

impl<S: Subscriber> Layer<S> for OperationLogLayer {
    fn on_event(&self, event: &Event<'_>, _context: Context<'_, S>) {
        let Some(id) = crate::operation::current() else {
            return;
        };
        let mut fields = Fields::default();
        event.record(&mut fields);
        let metadata = event.metadata();
        let progress = crate::operation::progress_for(&id);
        record(
            &id,
            LogLine {
                at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
                level: metadata.level().to_string(),
                target: metadata.target().to_string(),
                message: fields.message.unwrap_or_default(),
                operation_id: Some(id.clone()),
                project: Some(crate::project::current()),
                sandbox: crate::operation::sandbox(),
                workspace: crate::operation::workspace(),
                actor_uid: crate::operation::actor(),
                phase: progress.as_ref().map(|(phase, _)| phase.clone()),
                duration_ms: progress.map(|(_, elapsed)| elapsed.as_millis() as u64),
                error_code: fields.fields.remove("error_code"),
                fields: fields.fields,
            },
        );
    }
}

fn record(id: &str, line: LogLine) {
    let size = line_size(&line);
    let mut store = store().lock().unwrap_or_else(|error| error.into_inner());
    if !store.operations.contains_key(id) {
        while store.order.len() >= MAX_OPERATIONS {
            let Some(old) = store.order.pop_front() else {
                break;
            };
            if let Some(log) = store.operations.remove(&old) {
                store.bytes = store.bytes.saturating_sub(log.bytes);
            }
        }
        store.order.push_back(id.to_string());
        store
            .operations
            .insert(id.to_string(), OperationLog::default());
    }
    let mut removed = 0usize;
    {
        let log = store.operations.get_mut(id).expect("operation inserted");
        log.lines.push_back(line);
        log.bytes += size;
        while log.lines.len() > MAX_LINES || log.bytes > MAX_OPERATION_BYTES {
            let Some(old) = log.lines.pop_front() else {
                break;
            };
            let old_size = line_size(&old);
            log.bytes = log.bytes.saturating_sub(old_size);
            removed += old_size;
        }
    }
    store.bytes = store.bytes.saturating_add(size).saturating_sub(removed);
    while store.bytes > MAX_TOTAL_BYTES && store.order.len() > 1 {
        let Some(old) = store.order.pop_front() else {
            break;
        };
        if let Some(log) = store.operations.remove(&old) {
            store.bytes = store.bytes.saturating_sub(log.bytes);
        }
    }
}

fn line_size(line: &LogLine) -> usize {
    line.at.len()
        + line.level.len()
        + line.target.len()
        + line.message.len()
        + line
            .fields
            .iter()
            .map(|(key, value)| key.len() + value.len())
            .sum::<usize>()
        + 32
}

fn truncate(mut value: String, max: usize) -> String {
    if value.len() <= max {
        return value;
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
    value.push('…');
    value
}

#[derive(Default)]
struct Fields {
    message: Option<String>,
    fields: BTreeMap<String, String>,
}

impl Fields {
    fn insert(&mut self, name: &str, value: String) {
        if name == "message" {
            self.message = Some(truncate(value, MAX_MESSAGE_BYTES));
        } else if name != "operation_id" {
            self.fields
                .insert(name.to_string(), truncate(value, MAX_FIELD_BYTES));
        }
    }
}

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert(field.name(), value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.insert(field.name(), format!("{value:?}"));
    }

    // Numeric/bool fields previously hit the default no-op Visit methods
    // and silently vanished from `enclave logs` output (the stderr JSON
    // formatter keeps them). Record them like strings.
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.insert(field.name(), value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.insert(field.name(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.insert(field.name(), value.to_string());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.insert(field.name(), value.to_string());
    }
}

#[cfg(test)]
#[path = "../../tests/src/logging/operation.rs"]
mod tests;
