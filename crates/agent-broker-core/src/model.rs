//! Entity Profile v1 model (`agent-foundry.entity-profile.v1`) and strict validator.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::BrokerError;

/// Canonical schema identifier for entity profile documents.
pub const ENTITY_PROFILE_SCHEMA_V1: &str = "agent-foundry.entity-profile.v1";

/// Minimum allowed TTL for Tier 2 (`gated_pii`) grants in seconds.
pub const MIN_GATED_TTL_SECONDS: u64 = 60;

/// Default TTL for Tier 2 (`gated_pii`) grants in seconds.
pub const DEFAULT_GATED_TTL_SECONDS: u64 = 900;

/// Maximum allowed TTL for Tier 2 (`gated_pii`) grants in seconds.
pub const MAX_GATED_TTL_SECONDS: u64 = 86_400;

/// Maximum length for entity IDs, thread IDs, revisions, and field keys.
pub const MAX_ID_LEN: usize = 128;

/// Maximum length for display names and descriptions.
pub const MAX_DISPLAY_NAME_LEN: usize = 256;

/// Maximum length for approval request reasons.
pub const MAX_REASON_LEN: usize = 256;

/// Maximum length for `secretRef` URIs.
pub const MAX_SECRET_REF_LEN: usize = 512;

/// Maximum length for a single alias entry.
pub const MAX_ALIAS_LEN: usize = 128;

/// Maximum number of aliases per entity.
pub const MAX_ALIASES: usize = 32;

/// Maximum number of fields per entity profile.
pub const MAX_FIELDS: usize = 128;

/// Maximum byte length of a single entity profile JSON document.
pub const MAX_PROFILE_BYTES: usize = 256 * 1024;

/// Maximum total byte size across all JSON profiles loaded from a single store directory (16 MiB).
pub const MAX_STORE_TOTAL_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum byte length of a single public or gated field value serialized as JSON.
pub const MAX_FIELD_VALUE_BYTES: usize = 8 * 1024;

/// Default fail-closed allowlist of opaque `secretRef` URI schemes.
///
/// Network and credential-bearing connection-string schemes (`http`, `https`, `postgres`,
/// `mysql`, `redis`, `mongodb`, `amqp`, etc.) are intentionally excluded.
pub const DEFAULT_ALLOWED_SECRET_REF_SCHEMES: &[&str] =
    &["vault", "keychain", "secret", "kms", "sm", "op", "env"];

/// Configurable validator options.
#[derive(Debug, Clone)]
pub struct ValidatorConfig {
    /// Allowed URI schemes for Tier 3 `secret_ref` fields (lowercase ASCII).
    pub allowed_secret_ref_schemes: BTreeSet<String>,
}

impl Default for ValidatorConfig {
    fn default() -> Self {
        Self {
            allowed_secret_ref_schemes: DEFAULT_ALLOWED_SECRET_REF_SCHEMES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

/// Supported entity kinds in `agent-foundry.entity-profile.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    Organization,
    Customer,
    Person,
    Brand,
    Workspace,
}

impl EntityKind {
    /// Return the canonical snake_case string name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Organization => "organization",
            Self::Customer => "customer",
            Self::Person => "person",
            Self::Brand => "brand",
            Self::Workspace => "workspace",
        }
    }

    /// Parse a canonical snake_case entity kind name without echoing arbitrary input.
    pub fn parse(raw: &str) -> Result<Self, BrokerError> {
        match raw {
            "organization" => Ok(Self::Organization),
            "customer" => Ok(Self::Customer),
            "person" => Ok(Self::Person),
            "brand" => Ok(Self::Brand),
            "workspace" => Ok(Self::Workspace),
            _ => Err(BrokerError::Validation(
                "unknown entity kind (expected organization, customer, person, brand, or workspace)"
                    .into(),
            )),
        }
    }
}

impl fmt::Display for EntityKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Three-tier data classification for entity profile fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldTier {
    /// Tier 1: auto-readable, cached, included in startup projection.
    Public,
    /// Tier 2: permission-gated PII; requires active thread-scoped grant.
    GatedPii,
    /// Tier 3: opaque `secretRef` URI only; plaintext MUST never be stored or printed.
    SecretRef,
}

impl FieldTier {
    /// Return the canonical snake_case tier name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::GatedPii => "gated_pii",
            Self::SecretRef => "secret_ref",
        }
    }
}

/// A single classified field within an [`EntityProfile`].
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProfileField {
    /// Access tier for this field.
    pub tier: FieldTier,
    /// Non-secret value (allowed for `public` and `gated_pii`, forbidden for `secret_ref`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    /// Opaque secret reference URI (required for `secret_ref`, forbidden for other tiers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    /// Optional human-readable description of the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional TTL in seconds for Tier 2 (`gated_pii`) grants (60..=86400, default 900).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
}

/// Manual `Debug` implementation that redacts Tier 2 (`gated_pii`) values and Tier 3 `secretRef` URIs.
impl fmt::Debug for ProfileField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("ProfileField");
        s.field("tier", &self.tier);
        match self.tier {
            FieldTier::Public => {
                s.field("value", &self.value);
            }
            FieldTier::GatedPii => {
                s.field("value", &self.value.as_ref().map(|_| "[REDACTED]"));
            }
            FieldTier::SecretRef => {
                s.field("value", &self.value.as_ref().map(|_| "[REDACTED]"));
                s.field(
                    "secret_ref",
                    &self.secret_ref.as_ref().map(|_| "[REDACTED_REF]"),
                );
            }
        }
        s.field("description", &self.description);
        s.field("ttl_seconds", &self.ttl_seconds);
        s.finish()
    }
}

/// Entity Profile v1 document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntityProfile {
    /// Schema identifier; must be `agent-foundry.entity-profile.v1`.
    pub schema: String,
    /// Stable unique entity identifier.
    pub entity_id: String,
    /// Entity classification kind.
    pub kind: EntityKind,
    /// Human-readable display name.
    pub display_name: String,
    /// Optional alternative names or short codes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    /// Optional revision string for optimistic tracking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    /// Whether this entity represents the local operator/self (used by `whoami`).
    #[serde(default)]
    pub is_self: bool,
    /// Classified key/value fields.
    #[serde(default)]
    pub fields: BTreeMap<String, ProfileField>,
}

impl EntityProfile {
    /// Strictly parse a JSON string using [`ValidatorConfig::default`], rejecting duplicate keys
    /// at every nesting level and validating all invariants without leaking offending values.
    pub fn from_json_str_strict(raw: &str) -> Result<Self, BrokerError> {
        Self::from_json_str_strict_with_config(raw, &ValidatorConfig::default())
    }

    /// Strictly parse a JSON string with a custom [`ValidatorConfig`].
    pub fn from_json_str_strict_with_config(
        raw: &str,
        config: &ValidatorConfig,
    ) -> Result<Self, BrokerError> {
        if raw.len() > MAX_PROFILE_BYTES {
            return Err(BrokerError::SizeLimit(format!(
                "entity profile exceeds maximum size of {MAX_PROFILE_BYTES} bytes"
            )));
        }
        let mut de = serde_json::Deserializer::from_str(raw);
        let value = StrictJsonValue.deserialize(&mut de).map_err(|err| {
            let line = err.line();
            let col = err.column();
            let msg = err.to_string();
            if msg.starts_with("DUP_KEY:") {
                // Do not echo arbitrary duplicate key names (may contain sensitive data or be huge).
                BrokerError::DuplicateKey(format!("line {line}, column {col}"))
            } else {
                // Never forward raw serde_json error strings (they can quote offending values).
                BrokerError::Validation(format!("invalid JSON syntax at line {line}, column {col}"))
            }
        })?;
        de.end().map_err(|err| {
            BrokerError::Validation(format!(
                "trailing JSON data at line {}, column {}",
                err.line(),
                err.column()
            ))
        })?;

        let profile: Self = serde_json::from_value(value).map_err(|_| {
            // Never forward raw serde_json deserialization errors (they can quote field values).
            BrokerError::Validation(
                "entity profile does not conform to agent-foundry.entity-profile.v1 schema".into(),
            )
        })?;
        profile.validate_with_config(config)?;
        Ok(profile)
    }

    /// Validate all structural, length, character, and tier invariants using [`ValidatorConfig::default`].
    pub fn validate(&self) -> Result<(), BrokerError> {
        self.validate_with_config(&ValidatorConfig::default())
    }

    /// Validate all invariants using the provided [`ValidatorConfig`].
    pub fn validate_with_config(&self, config: &ValidatorConfig) -> Result<(), BrokerError> {
        if self.schema != ENTITY_PROFILE_SCHEMA_V1 {
            return Err(BrokerError::Validation(format!(
                "unsupported schema; expected `{ENTITY_PROFILE_SCHEMA_V1}`"
            )));
        }

        validate_identifier("entityId", &self.entity_id)?;
        validate_text(
            "displayName",
            &self.display_name,
            MAX_DISPLAY_NAME_LEN,
            false,
        )?;

        if let Some(ref rev) = self.revision {
            validate_identifier("revision", rev)?;
        }

        if self.aliases.len() > MAX_ALIASES {
            return Err(BrokerError::Validation(format!(
                "aliases count {} exceeds maximum {MAX_ALIASES}",
                self.aliases.len()
            )));
        }
        let mut seen_aliases = BTreeSet::new();
        for (idx, alias) in self.aliases.iter().enumerate() {
            validate_text(&format!("aliases[{idx}]"), alias, MAX_ALIAS_LEN, false)?;
            if !seen_aliases.insert(alias.as_str()) {
                return Err(BrokerError::Validation(format!(
                    "duplicate alias at index {idx}"
                )));
            }
        }

        if self.fields.len() > MAX_FIELDS {
            return Err(BrokerError::Validation(format!(
                "fields count {} exceeds maximum {MAX_FIELDS}",
                self.fields.len()
            )));
        }

        for (key, field) in &self.fields {
            validate_identifier("field key", key)?;
            if let Some(ref desc) = field.description {
                validate_text(
                    &format!("fields.{key}.description"),
                    desc,
                    MAX_DISPLAY_NAME_LEN,
                    true,
                )?;
            }

            match field.tier {
                FieldTier::Public => {
                    if field.secret_ref.is_some() {
                        return Err(BrokerError::Validation(format!(
                            "public field `{key}` must not set secretRef"
                        )));
                    }
                    if field.ttl_seconds.is_some() {
                        return Err(BrokerError::Validation(format!(
                            "public field `{key}` must not set ttlSeconds"
                        )));
                    }
                    let val = field.value.as_ref().ok_or_else(|| {
                        BrokerError::Validation(format!("public field `{key}` must set value"))
                    })?;
                    validate_field_value_size(key, val)?;
                }
                FieldTier::GatedPii => {
                    if field.secret_ref.is_some() {
                        return Err(BrokerError::Validation(format!(
                            "gated_pii field `{key}` must not set secretRef"
                        )));
                    }
                    let val = field.value.as_ref().ok_or_else(|| {
                        BrokerError::Validation(format!("gated_pii field `{key}` must set value"))
                    })?;
                    validate_field_value_size(key, val)?;
                    if let Some(ttl) = field.ttl_seconds {
                        validate_ttl_seconds(key, ttl)?;
                    }
                }
                FieldTier::SecretRef => {
                    if field.value.is_some() {
                        return Err(BrokerError::Validation(format!(
                            "secret_ref field `{key}` must not contain plaintext value"
                        )));
                    }
                    if field.ttl_seconds.is_some() {
                        return Err(BrokerError::Validation(format!(
                            "secret_ref field `{key}` must not set ttlSeconds"
                        )));
                    }
                    let secret_ref = field.secret_ref.as_deref().ok_or_else(|| {
                        BrokerError::Validation(format!(
                            "secret_ref field `{key}` must set opaque secretRef URI"
                        ))
                    })?;
                    validate_secret_ref(key, secret_ref, &config.allowed_secret_ref_schemes)?;
                }
            }
        }

        Ok(())
    }

    /// Return the effective TTL in seconds for a `gated_pii` field.
    pub fn effective_ttl_seconds(field: &ProfileField) -> u64 {
        field.ttl_seconds.unwrap_or(DEFAULT_GATED_TTL_SECONDS)
    }
}

/// Validate a bounded TTL in seconds (`60..=86400`).
pub fn validate_ttl_seconds(label: &str, ttl: u64) -> Result<(), BrokerError> {
    if !(MIN_GATED_TTL_SECONDS..=MAX_GATED_TTL_SECONDS).contains(&ttl) {
        return Err(BrokerError::Validation(format!(
            "`{label}` ttlSeconds {ttl} out of bounds ({MIN_GATED_TTL_SECONDS}..={MAX_GATED_TTL_SECONDS})"
        )));
    }
    Ok(())
}

/// Validate an identifier (entity ID, field key, revision, thread ID).
/// Enforces a conservative ASCII allowlist `[A-Za-z0-9._:-]`, rejecting control chars,
/// whitespace, CR/LF/NUL, bidi overrides, zero-width chars, and non-ASCII lookalikes.
pub fn validate_identifier(label: &str, value: &str) -> Result<(), BrokerError> {
    if value.is_empty() {
        return Err(BrokerError::Validation(format!(
            "{label} must not be empty"
        )));
    }
    if value.len() > MAX_ID_LEN {
        return Err(BrokerError::Validation(format!(
            "{label} exceeds maximum length of {MAX_ID_LEN} bytes"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(BrokerError::Validation(format!(
            "{label} contains forbidden characters (allowed: ASCII letters, digits, `-`, `_`, `.`, `:`)"
        )));
    }
    Ok(())
}

/// Validate an approval request `reason` string (bounded length, no control, bidi, or zero-width chars).
pub fn validate_reason(reason: &str) -> Result<(), BrokerError> {
    validate_text("reason", reason, MAX_REASON_LEN, true)
}

fn validate_text(
    label: &str,
    value: &str,
    max_len: usize,
    allow_empty: bool,
) -> Result<(), BrokerError> {
    if !allow_empty && value.trim().is_empty() {
        return Err(BrokerError::Validation(format!(
            "{label} must not be empty"
        )));
    }
    if value.len() > max_len {
        return Err(BrokerError::Validation(format!(
            "{label} exceeds maximum length of {max_len} bytes"
        )));
    }
    if value.chars().any(is_forbidden_text_char) {
        return Err(BrokerError::Validation(format!(
            "{label} contains forbidden control, bidirectional, or zero-width characters"
        )));
    }
    Ok(())
}

fn is_forbidden_text_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\0' | '\r'
                | '\n'
                // Zero-width and joiner characters
                | '\u{200B}'..='\u{200D}'
                | '\u{2060}'
                | '\u{FEFF}'
                // Line/paragraph separators
                | '\u{2028}'
                | '\u{2029}'
                // Bidirectional formatting controls
                | '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn validate_secret_ref(
    key: &str,
    secret_ref: &str,
    allowed_schemes: &BTreeSet<String>,
) -> Result<(), BrokerError> {
    if secret_ref.is_empty() {
        return Err(BrokerError::Validation(format!(
            "secret_ref field `{key}` secretRef must not be empty"
        )));
    }
    if secret_ref.len() > MAX_SECRET_REF_LEN {
        return Err(BrokerError::Validation(format!(
            "secret_ref field `{key}` secretRef exceeds maximum length of {MAX_SECRET_REF_LEN} bytes"
        )));
    }
    if secret_ref
        .chars()
        .any(|c| is_forbidden_text_char(c) || c.is_whitespace())
    {
        return Err(BrokerError::Validation(format!(
            "secret_ref field `{key}` secretRef contains forbidden control or whitespace characters"
        )));
    }
    let Some((scheme, rest)) = secret_ref.split_once("://") else {
        return Err(BrokerError::Validation(format!(
            "secret_ref field `{key}` secretRef must be an opaque URI containing `://`"
        )));
    };
    let lower_scheme = scheme.to_ascii_lowercase();
    if lower_scheme.is_empty()
        || !lower_scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return Err(BrokerError::Validation(format!(
            "secret_ref field `{key}` secretRef has invalid URI scheme"
        )));
    }
    if !allowed_schemes.contains(&lower_scheme) {
        return Err(BrokerError::Validation(format!(
            "secret_ref field `{key}` uses disallowed URI scheme"
        )));
    }
    if rest.is_empty() {
        return Err(BrokerError::Validation(format!(
            "secret_ref field `{key}` secretRef URI path must not be empty"
        )));
    }
    // Reject userinfo (`@`), query strings (`?`), and fragments (`#`) which commonly carry credentials.
    if rest.contains(['@', '?', '#']) {
        return Err(BrokerError::Validation(format!(
            "secret_ref field `{key}` secretRef must not contain userinfo (`@`), query (`?`), or fragment (`#`)"
        )));
    }
    // Conservative ASCII path allowlist (no bidi, zero-width, non-ASCII lookalikes, or backslashes).
    if !rest
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b':'))
    {
        return Err(BrokerError::Validation(format!(
            "secret_ref field `{key}` secretRef path contains forbidden characters"
        )));
    }
    Ok(())
}

fn validate_field_value_size(key: &str, val: &serde_json::Value) -> Result<(), BrokerError> {
    let encoded = serde_json::to_vec(val)
        .map_err(|_| BrokerError::Validation(format!("field `{key}` value is not serializable")))?;
    if encoded.len() > MAX_FIELD_VALUE_BYTES {
        return Err(BrokerError::SizeLimit(format!(
            "field `{key}` value exceeds maximum size of {MAX_FIELD_VALUE_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Custom deserializer that rejects duplicate JSON object keys at any depth.
struct StrictJsonValue;

impl<'de> DeserializeSeed<'de> for StrictJsonValue {
    type Value = serde_json::Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictJsonVisitor)
    }
}

struct StrictJsonVisitor;

impl<'de> Visitor<'de> for StrictJsonVisitor {
    type Value = serde_json::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::from(v))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::from(v))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        serde_json::Number::from_f64(v)
            .map(serde_json::Value::Number)
            .ok_or_else(|| de::Error::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictJsonValue)? {
            items.push(elem);
        }
        Ok(serde_json::Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut obj = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if obj.contains_key(&key) {
                return Err(de::Error::custom("DUP_KEY:"));
            }
            let value = map.next_value_seed(StrictJsonValue)?;
            obj.insert(key, value);
        }
        Ok(serde_json::Value::Object(obj))
    }
}
