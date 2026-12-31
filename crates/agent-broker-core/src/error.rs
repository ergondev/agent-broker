//! Error types and redaction helpers for `agent-broker-core`.

use thiserror::Error;

/// Errors returned by profile loading, validation, policy evaluation, and rendering.
#[derive(Debug, Error)]
pub enum BrokerError {
    /// Input JSON or profile schema validation failed.
    #[error("validation error: {0}")]
    Validation(String),

    /// Duplicate JSON object key detected during strict parsing.
    #[error("duplicate key `{0}` in JSON input")]
    DuplicateKey(String),

    /// Requested entity ID was not found in the store.
    #[error("entity not found: {0}")]
    NotFound(String),

    /// Path traversal, symlink escape, or invalid filesystem path.
    #[error("unsafe path: {0}")]
    UnsafePath(String),

    /// Input exceeded a configured byte limit.
    #[error("size limit exceeded: {0}")]
    SizeLimit(String),

    /// Tier 3 secret field was requested for plaintext disclosure.
    #[error(
        "DENY_NEVER_PRINT: secret_ref field `{field}` on entity `{entity_id}` cannot be returned to agent context"
    )]
    DenyNeverPrint { entity_id: String, field: String },

    /// External or default approval hook denied access.
    #[error("approval denied: {0}")]
    ApprovalDenied(String),

    /// Cross-project, revoked, depth-exceeded, or read-only namespace violation.
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// Secret handoff hook rejected or failed the opaque handoff.
    #[error("secret handoff error: {0}")]
    SecretHandoff(String),

    /// Store I/O error.
    #[error("store I/O error: {0}")]
    Io(String),

    /// Invalid CLI or runtime configuration.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

impl BrokerError {
    /// Return a stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Validation(_) => "VALIDATION_ERROR",
            Self::DuplicateKey(_) => "DUPLICATE_KEY",
            Self::NotFound(_) => "NOT_FOUND",
            Self::UnsafePath(_) => "UNSAFE_PATH",
            Self::SizeLimit(_) => "SIZE_LIMIT",
            Self::DenyNeverPrint { .. } => "DENY_NEVER_PRINT",
            Self::ApprovalDenied(_) => "APPROVAL_DENIED",
            Self::Forbidden(_) => "FORBIDDEN",
            Self::SecretHandoff(_) => "SECRET_HANDOFF_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::InvalidArgument(_) => "INVALID_ARGUMENT",
        }
    }
}

/// Redact likely secret-bearing tokens from error messages before emitting them externally.
pub fn redact_error_message(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    for word in message.split_inclusive(char::is_whitespace) {
        let trimmed = word.trim_end();
        let trailing = &word[trimmed.len()..];
        let lower = trimmed.to_ascii_lowercase();
        let looks_sensitive = lower.starts_with("secret:")
            || lower.starts_with("bearer")
            || lower.starts_with("sk-")
            || lower.starts_with("ghp_")
            || lower.starts_with("github_pat_")
            || (lower.contains('=')
                && (lower.contains("token=")
                    || lower.contains("password=")
                    || lower.contains("secret=")
                    || lower.contains("apikey=")
                    || lower.contains("api_key=")));
        if looks_sensitive {
            out.push_str("[REDACTED]");
            out.push_str(trailing);
        } else {
            out.push_str(word);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_obvious_secret_tokens() {
        let msg = "failed with token=abc123 and sk-supersecret";
        let redacted = redact_error_message(msg);
        assert!(!redacted.contains("abc123"));
        assert!(!redacted.contains("sk-supersecret"));
        assert!(redacted.contains("[REDACTED]"));
    }

    #[test]
    fn preserves_normal_error_text() {
        let msg = "entity not found: acme-corp";
        assert_eq!(redact_error_message(msg), msg);
    }
}
