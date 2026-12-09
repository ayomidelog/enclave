use super::*;

/// Options for [`Workspace::clone_with_options`] and [`Workspace::clone_many`].
#[derive(Debug, Clone, Default)]
pub struct CloneOptions {
    pub from_snapshot: Option<String>,
    pub quiesce: bool,
    pub keep_partial: bool,
    pub limits: Option<Value>,
}

impl CloneOptions {
    pub(crate) fn apply(&self, body: &mut Value) {
        if let Some(snapshot) = &self.from_snapshot {
            body["from_snapshot"] = Value::String(snapshot.clone());
        }
        if self.quiesce {
            body["quiesce"] = Value::Bool(true);
        }
        if self.keep_partial {
            body["keep_partial"] = Value::Bool(true);
        }
        if let Some(limits) = &self.limits {
            body["limits"] = limits.clone();
        }
    }
}
