//! Deterministic, bounded startup context renderer emitting Tier 1 `public` facts only.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::BrokerError;
use crate::model::{EntityKind, EntityProfile, FieldTier};

/// Default maximum byte budget for rendered startup context.
pub const DEFAULT_MAX_STARTUP_BYTES: usize = 2048;

/// Output format for [`render_startup_context`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderFormat {
    Markdown,
    Json,
}

impl RenderFormat {
    /// Parse `markdown` or `json`.
    pub fn parse(raw: &str) -> Result<Self, BrokerError> {
        match raw {
            "markdown" | "md" => Ok(Self::Markdown),
            "json" => Ok(Self::Json),
            other => Err(BrokerError::InvalidArgument(format!(
                "unsupported render format `{other}` (expected markdown or json)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StartupEntity {
    entity_id: String,
    kind: EntityKind,
    display_name: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    fields: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StartupProjection {
    entities: Vec<StartupEntity>,
    truncated: bool,
}

/// Render Tier 1 `public` facts from `profiles` into a deterministic, byte-bounded block.
///
/// Guaranteed never to include Tier 2 (`gated_pii`) or Tier 3 (`secret_ref`) fields or values.
pub fn render_startup_context(
    profiles: &[EntityProfile],
    format: RenderFormat,
    max_bytes: usize,
) -> Result<String, BrokerError> {
    if max_bytes == 0 {
        return Err(BrokerError::InvalidArgument(
            "max_bytes must be greater than 0".into(),
        ));
    }

    let mut sorted: Vec<&EntityProfile> = profiles.iter().collect();
    sorted.sort_by(|a, b| {
        b.is_self
            .cmp(&a.is_self)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.entity_id.cmp(&b.entity_id))
    });

    match format {
        RenderFormat::Markdown => Ok(render_markdown(&sorted, max_bytes)),
        RenderFormat::Json => render_json(&sorted, max_bytes),
    }
}

fn render_markdown(profiles: &[&EntityProfile], max_bytes: usize) -> String {
    let header = "# Context (Tier 1 public)\n";
    let trunc_note = "\n<!-- truncated -->\n";
    if max_bytes < header.len() {
        return truncate_utf8(header, max_bytes);
    }

    let mut out = String::from(header);
    let mut truncated = false;

    for profile in profiles {
        let mut block = format!(
            "\n## {} ({})\n",
            escape_markdown_inline(&profile.display_name),
            profile.kind
        );
        block.push_str(&format!("- entityId: `{}`\n", profile.entity_id));
        if !profile.aliases.is_empty() {
            let escaped_aliases: Vec<String> = profile
                .aliases
                .iter()
                .map(|a| escape_markdown_inline(a))
                .collect();
            block.push_str(&format!("- aliases: {}\n", escaped_aliases.join(", ")));
        }
        for (key, field) in &profile.fields {
            if field.tier != FieldTier::Public {
                continue;
            }
            if let Some(ref value) = field.value {
                let rendered = format_inline_value(value);
                block.push_str(&format!("- {key}: {rendered}\n"));
            }
        }

        if out.len() + block.len() <= max_bytes {
            out.push_str(&block);
        } else if out.len() + trunc_note.len() <= max_bytes {
            out.push_str(trunc_note);
            truncated = true;
            break;
        } else {
            truncated = true;
            break;
        }
    }

    if truncated && out.len() > max_bytes {
        out = truncate_utf8(&out, max_bytes);
    }
    out
}

fn render_json(profiles: &[&EntityProfile], max_bytes: usize) -> Result<String, BrokerError> {
    let mut entities: Vec<StartupEntity> = Vec::new();
    let mut truncated = false;

    for profile in profiles {
        let mut fields = BTreeMap::new();
        for (key, field) in &profile.fields {
            if field.tier != FieldTier::Public {
                continue;
            }
            if let Some(ref value) = field.value {
                fields.insert(key.clone(), value.clone());
            }
        }
        let candidate = StartupEntity {
            entity_id: profile.entity_id.clone(),
            kind: profile.kind,
            display_name: profile.display_name.clone(),
            fields,
        };
        entities.push(candidate);
        let proj = StartupProjection {
            entities: entities.clone(),
            truncated: false,
        };
        let encoded = serde_json::to_string(&proj).map_err(|err| {
            BrokerError::Validation(format!("failed to serialize startup context: {err}"))
        })?;
        if encoded.len() > max_bytes {
            entities.pop();
            truncated = true;
            break;
        }
    }

    let proj = StartupProjection {
        entities,
        truncated,
    };
    let encoded = serde_json::to_string(&proj).map_err(|err| {
        BrokerError::Validation(format!("failed to serialize startup context: {err}"))
    })?;
    if encoded.len() <= max_bytes {
        Ok(encoded)
    } else {
        // Fallback when even an empty envelope exceeds a tiny max_bytes cap.
        let minimal = "{}";
        if max_bytes >= minimal.len() {
            Ok(minimal.to_owned())
        } else {
            Err(BrokerError::SizeLimit(format!(
                "max_bytes ({max_bytes}) too small for JSON output"
            )))
        }
    }
}

fn format_inline_value(value: &serde_json::Value) -> String {
    let raw = match value {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    escape_markdown_inline(&raw)
}

fn escape_markdown_inline(input: &str) -> String {
    input
        .replace(['\r', '\n', '\u{2028}', '\u{2029}'], " ")
        .replace('`', "'")
        .replace("<!--", "&lt;!--")
        .replace("-->", "--&gt;")
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}
