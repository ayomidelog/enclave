//! Structured Enclavefile diagnostics.

use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EnclavefileDiagnostic {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
}

impl EnclavefileDiagnostic {
    pub(super) fn new(code: &str, field: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
            field: Some(field.to_string()),
            line: None,
        }
    }
}

pub(super) fn toml_diagnostic(content: &str, error: &toml::de::Error) -> EnclavefileDiagnostic {
    EnclavefileDiagnostic {
        code: "ENCLAVEFILE_TOML".to_string(),
        message: error.to_string(),
        field: None,
        line: error
            .span()
            .map(|span| line_for_offset(content, span.start)),
    }
}

pub(super) fn field_line(content: &str, field: &str) -> Option<u64> {
    let parts = field.split('.').collect::<Vec<_>>();
    let section = match parts.as_slice() {
        ["sandbox", ..] => Some("[sandbox]".to_string()),
        ["workspace", name, ..] => Some(format!("[workspace.{name}]")),
        _ => None,
    };
    let lines = content.lines().collect::<Vec<_>>();
    let start = section
        .as_deref()
        .and_then(|section| lines.iter().position(|line| line.trim() == section))
        .unwrap_or(0);
    let needle = parts.last()?;
    for (index, line) in lines.iter().enumerate().skip(start) {
        let trimmed = line.trim_start();
        if trimmed.starts_with(&format!("{needle} ")) || trimmed.starts_with(&format!("{needle}="))
        {
            return Some(index as u64 + 1);
        }
    }
    lines
        .iter()
        .position(|line| line.contains(needle))
        .map(|index| index as u64 + 1)
}

fn line_for_offset(content: &str, offset: usize) -> u64 {
    let offset = offset.min(content.len());
    content[..offset]
        .bytes()
        .filter(|byte| *byte == b'\n')
        .count() as u64
        + 1
}
