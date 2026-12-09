//! Removing injected token values from captured output.
//!
//! A command run in a workspace can print a token it holds — `env`, a failing
//! curl that echoes its headers, a script that logs what it was given. The
//! workspace is entitled to the token, but the output of the command travels
//! further than the workspace does: into a terminal, a log, a CI job, a bug
//! report. Scrubbing is what keeps the credential from travelling with it.

/// What a removed value is replaced with.
pub(super) const REDACTED: &str = "[REDACTED]";

/// A scrubber for output that arrives in chunks.
///
/// A value can straddle two frames, so the bytes that could still become a
/// secret are held back until the next chunk or the end of the stream. Nothing
/// else is delayed, and the held suffix is bounded by the longest secret.
pub struct StreamingScrubber {
    secrets: Vec<Vec<u8>>,
    max_len: usize,
    pending: Vec<u8>,
}

impl StreamingScrubber {
    pub fn new(secrets: &[String]) -> Self {
        let secrets: Vec<Vec<u8>> = secrets
            .iter()
            .map(|secret| secret.as_bytes().to_vec())
            .filter(|secret| !secret.is_empty())
            .collect();
        let max_len = secrets.iter().map(Vec::len).max().unwrap_or(0);
        Self {
            secrets,
            max_len,
            pending: Vec::new(),
        }
    }

    /// Add secrets discovered after the stream opened.
    ///
    /// Old values are retained. A token that was rotated away is still a
    /// credential, and output produced before the rotation may still be in
    /// flight.
    pub fn add_secrets(&mut self, secrets: &[String]) {
        for secret in secrets {
            if secret.is_empty()
                || self
                    .secrets
                    .iter()
                    .any(|existing| existing.as_slice() == secret.as_bytes())
            {
                continue;
            }
            let bytes = secret.as_bytes().to_vec();
            self.max_len = self.max_len.max(bytes.len());
            self.secrets.push(bytes);
        }
    }

    pub fn push(&mut self, bytes: &[u8]) -> Vec<u8> {
        self.pending.extend_from_slice(bytes);
        self.drain(false)
    }

    pub fn finish(&mut self) -> Vec<u8> {
        self.drain(true)
    }

    fn drain(&mut self, final_chunk: bool) -> Vec<u8> {
        if self.secrets.is_empty() {
            let output = std::mem::take(&mut self.pending);
            return output;
        }
        let mut output = Vec::with_capacity(self.pending.len());
        let mut index = 0;
        while index < self.pending.len() {
            let rest = &self.pending[index..];
            if !final_chunk && self.is_proper_prefix(rest) {
                break;
            }
            if let Some(secret) = self.longest_match(rest) {
                output.extend_from_slice(REDACTED.as_bytes());
                index += secret;
                continue;
            }
            output.push(self.pending[index]);
            index += 1;
        }
        self.pending.drain(..index);
        output
    }

    fn longest_match(&self, bytes: &[u8]) -> Option<usize> {
        self.secrets
            .iter()
            .filter(|secret| bytes.starts_with(secret))
            .map(Vec::len)
            .max()
    }

    fn is_proper_prefix(&self, bytes: &[u8]) -> bool {
        bytes.len() < self.max_len
            && self
                .secrets
                .iter()
                .any(|secret| secret.len() > bytes.len() && secret.starts_with(bytes))
    }
}

/// Replace every occurrence of every secret in `text`.
///
/// One pass, matching the longest secret at each position. Longest-first is what
/// keeps one secret from leaving a fragment of another behind: if `abc` and
/// `abcdef` are both injected and the text holds `abcdef`, replacing `abc` first
/// would leave `[REDACTED]def`.
///
/// An empty secret is ignored rather than matched, because an empty needle
/// matches at every position and would redact the whole output.
pub fn scrub_secrets(text: &str, secrets: &[String]) -> String {
    let secrets: Vec<&[u8]> = secrets
        .iter()
        .map(String::as_bytes)
        .filter(|secret| !secret.is_empty())
        .collect();
    if secrets.is_empty() {
        return text.to_string();
    }

    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    while index < bytes.len() {
        let matched = secrets
            .iter()
            .filter(|secret| bytes[index..].starts_with(secret))
            .max_by_key(|secret| secret.len());
        match matched {
            Some(secret) => {
                out.push_str(REDACTED);
                index += secret.len();
            }
            None => {
                // Copied a character at a time rather than a byte at a time, so
                // output that is not ASCII survives unchanged.
                let character = text[index..]
                    .chars()
                    .next()
                    .expect("index is always on a character boundary here");
                out.push(character);
                index += character.len_utf8();
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "../../tests/src/auth/scrub.rs"]
mod tests;
