//! Policy evaluation and thread-scoped monotonic TTL grant cache.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::BrokerError;
use crate::model::{
    DEFAULT_GATED_TTL_SECONDS, EntityKind, EntityProfile, FieldTier, ProfileField,
    validate_identifier, validate_reason, validate_ttl_seconds,
};
use crate::traits::{
    ApprovalDecision, ApprovalHook, ApprovalRequest, ApprovalSubject, ApprovalTarget,
    DenyAllApprovalHook, ProfileStore, SecretHandoffHook, SecretHandoffReceipt,
};

/// Tier 1 summary returned by [`BrokerEngine::whoami`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WhoAmI {
    pub organization: Option<EntityView>,
    pub person: Option<EntityView>,
}

/// Lightweight directory listing entry returned by [`BrokerEngine::list_entities`].
/// Never contains Tier 2 or Tier 3 values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntitySummary {
    pub entity_id: String,
    pub kind: EntityKind,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
}

/// Field projection returned in an [`EntityView`].
///
/// Tier 3 (`secret_ref`) fields never expose their raw `secretRef` URI to agent context;
/// only `present: true` and `redacted: true` metadata are returned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldView {
    pub tier: FieldTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub present: Option<bool>,
    #[serde(default)]
    pub redacted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Filtered view of an entity profile scoped to a thread's active grants.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntityView {
    pub entity_id: String,
    pub kind: EntityKind,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    pub fields: BTreeMap<String, FieldView>,
}

/// Result of invoking [`BrokerEngine::request_fields`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestFieldsResult {
    pub approval_id: String,
    pub approved: bool,
    pub granted_fields: Vec<String>,
    pub ttl_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct GrantKey {
    thread_id: String,
    entity_id: String,
    field: String,
}

#[derive(Default)]
struct GrantState {
    grants: BTreeMap<GrantKey, Instant>,
    revoke_generations: BTreeMap<String, u64>,
}

/// Core policy engine combining a [`ProfileStore`], [`ApprovalHook`], optional [`SecretHandoffHook`],
/// and a thread-scoped TTL grant cache backed by monotonic `Instant` expiry and per-thread
/// revocation generation counters.
pub struct BrokerEngine {
    store: Arc<dyn ProfileStore>,
    approval: Arc<dyn ApprovalHook>,
    secret_handoff: Option<Arc<dyn SecretHandoffHook>>,
    state: Mutex<GrantState>,
}

impl BrokerEngine {
    /// Create a new engine with the fail-closed [`DenyAllApprovalHook`].
    pub fn new(store: Arc<dyn ProfileStore>) -> Self {
        Self::with_hooks(store, Arc::new(DenyAllApprovalHook), None)
    }

    /// Create a new engine with explicit approval and optional secret handoff hooks.
    pub fn with_hooks(
        store: Arc<dyn ProfileStore>,
        approval: Arc<dyn ApprovalHook>,
        secret_handoff: Option<Arc<dyn SecretHandoffHook>>,
    ) -> Self {
        Self {
            store,
            approval,
            secret_handoff,
            state: Mutex::new(GrantState::default()),
        }
    }

    /// Return Tier 1 `organization` and `person` summaries.
    ///
    /// `person` is returned ONLY when explicitly marked `isSelf: true` so arbitrary customer
    /// or contact person records are never mistaken for the local operator.
    pub fn whoami(&self) -> Result<WhoAmI, BrokerError> {
        let all = self.store.list(None)?;
        let organization = all
            .iter()
            .find(|p| p.kind == EntityKind::Organization && p.is_self)
            .or_else(|| all.iter().find(|p| p.kind == EntityKind::Organization))
            .map(Self::tier1_only_view);
        let person = all
            .iter()
            .find(|p| p.kind == EntityKind::Person && p.is_self)
            .map(Self::tier1_only_view);
        Ok(WhoAmI {
            organization,
            person,
        })
    }

    /// List entity IDs, kinds, display names, aliases, and revisions (no Tier 2/3 values).
    pub fn list_entities(
        &self,
        kind_filter: Option<EntityKind>,
    ) -> Result<Vec<EntitySummary>, BrokerError> {
        let profiles = self.store.list(kind_filter)?;
        Ok(profiles
            .into_iter()
            .map(|p| EntitySummary {
                entity_id: p.entity_id,
                kind: p.kind,
                display_name: p.display_name,
                aliases: p.aliases,
                revision: p.revision,
            })
            .collect())
    }

    /// Return an entity view scoped to `thread_id`.
    /// - Tier 1 (`public`) values are always returned.
    /// - Tier 2 (`gated_pii`) values are returned ONLY when an unexpired grant exists for `(thread_id, entity_id, field)`;
    ///   otherwise they are omitted and marked `redacted: true`.
    /// - Tier 3 (`secret_ref`) fields NEVER return plaintext values or raw `secretRef` URIs;
    ///   only `{ tier: "secret_ref", present: true, redacted: true }` metadata is returned.
    pub fn get_entity(
        &self,
        thread_id: Option<&str>,
        entity_id: &str,
        include_fields: Option<&[String]>,
    ) -> Result<EntityView, BrokerError> {
        if let Some(tid) = thread_id {
            validate_identifier("threadId", tid)?;
        }
        let profile = self.store.get(entity_id)?;
        let now = Instant::now();
        let mut state = self.state.lock().expect("grant cache lock");
        state.grants.retain(|_, exp| *exp > now);

        let mut fields = BTreeMap::new();
        for (key, field) in &profile.fields {
            if let Some(filter) = include_fields
                && !filter.iter().any(|f| f == key)
            {
                continue;
            }
            let view = match field.tier {
                FieldTier::Public => FieldView {
                    tier: FieldTier::Public,
                    value: field.value.clone(),
                    present: None,
                    redacted: false,
                    description: field.description.clone(),
                },
                FieldTier::GatedPii => {
                    let granted = thread_id.is_some_and(|tid| {
                        let gk = GrantKey {
                            thread_id: tid.to_owned(),
                            entity_id: profile.entity_id.clone(),
                            field: key.clone(),
                        };
                        state.grants.get(&gk).is_some_and(|exp| *exp > now)
                    });
                    if granted {
                        FieldView {
                            tier: FieldTier::GatedPii,
                            value: field.value.clone(),
                            present: None,
                            redacted: false,
                            description: field.description.clone(),
                        }
                    } else {
                        FieldView {
                            tier: FieldTier::GatedPii,
                            value: None,
                            present: None,
                            redacted: true,
                            description: field.description.clone(),
                        }
                    }
                }
                FieldTier::SecretRef => FieldView {
                    tier: FieldTier::SecretRef,
                    value: None,
                    present: Some(true),
                    redacted: true,
                    description: field.description.clone(),
                },
            };
            fields.insert(key.clone(), view);
        }

        Ok(EntityView {
            entity_id: profile.entity_id,
            kind: profile.kind,
            display_name: profile.display_name,
            aliases: profile.aliases,
            revision: profile.revision,
            fields,
        })
    }

    /// Request temporary access to Tier 2 (`gated_pii`) fields for `thread_id`.
    /// Rejects any Tier 3 (`secret_ref`) field with [`BrokerError::DenyNeverPrint`].
    pub fn request_fields(
        &self,
        thread_id: &str,
        entity_id: &str,
        fields: &[String],
        reason: &str,
        ttl_seconds: Option<u64>,
    ) -> Result<RequestFieldsResult, BrokerError> {
        validate_identifier("threadId", thread_id)?;
        validate_identifier("entityId", entity_id)?;
        validate_reason(reason)?;
        if fields.is_empty() {
            return Err(BrokerError::InvalidArgument(
                "at least one field must be requested".into(),
            ));
        }

        let profile = self.store.get(entity_id)?;
        let mut gated_to_request = Vec::new();
        let mut requested_set = BTreeSet::new();
        let mut min_effective_ttl = ttl_seconds.unwrap_or(DEFAULT_GATED_TTL_SECONDS);
        validate_ttl_seconds("ttlSeconds", min_effective_ttl)?;

        for field_name in fields {
            validate_identifier("field", field_name)?;
            let field = profile
                .fields
                .get(field_name)
                .ok_or_else(|| BrokerError::NotFound("field not found on entity".into()))?;
            match field.tier {
                FieldTier::SecretRef => {
                    return Err(BrokerError::DenyNeverPrint {
                        entity_id: entity_id.to_owned(),
                        field: field_name.clone(),
                    });
                }
                FieldTier::GatedPii => {
                    if requested_set.insert(field_name.clone()) {
                        let cap = EntityProfile::effective_ttl_seconds(field);
                        if cap < min_effective_ttl {
                            min_effective_ttl = cap;
                        }
                        gated_to_request.push(field_name.clone());
                    }
                }
                FieldTier::Public => {}
            }
        }

        let approval_id = generate_approval_id()?;

        if gated_to_request.is_empty() {
            return Ok(RequestFieldsResult {
                approval_id,
                approved: true,
                granted_fields: Vec::new(),
                ttl_seconds: 0,
                reason: Some("requested fields are public and already readable".into()),
            });
        }

        // Capture revocation generation BEFORE invoking the external approval hook (M2).
        let gen_before = {
            let state = self.state.lock().expect("grant cache lock");
            state
                .revoke_generations
                .get(thread_id)
                .copied()
                .unwrap_or(0)
        };

        let req = ApprovalRequest {
            schema_version: 1,
            approval_id: approval_id.clone(),
            action: "access_grant".into(),
            grant_scope: "same_thread".into(),
            title: format!("Access gated PII on {entity_id}"),
            summary: format!(
                "Thread {thread_id} requested fields [{}] for {min_effective_ttl}s",
                gated_to_request.join(", ")
            ),
            reason: reason.to_owned(),
            subject: ApprovalSubject {
                thread: thread_id.to_owned(),
            },
            target: ApprovalTarget {
                entity_id: entity_id.to_owned(),
                fields: gated_to_request,
                requested_ttl_seconds: min_effective_ttl,
            },
        };

        match self.approval.request_approval(&req)? {
            ApprovalDecision::Approved {
                fields: approved_fields,
                ttl_seconds,
            } => {
                validate_ttl_seconds("approved ttlSeconds", ttl_seconds)?;
                // Only accept fields that were actually in the original request set (M1).
                let filtered: Vec<String> = approved_fields
                    .into_iter()
                    .filter(|f| requested_set.contains(f))
                    .collect();
                if filtered.is_empty() {
                    return Ok(RequestFieldsResult {
                        approval_id,
                        approved: false,
                        granted_fields: Vec::new(),
                        ttl_seconds: 0,
                        reason: Some("approval contained no requested gated_pii fields".into()),
                    });
                }

                let bounded_ttl = ttl_seconds.min(min_effective_ttl);
                let inserted = self.grant_if_generation_matches(
                    thread_id,
                    &profile,
                    &filtered,
                    bounded_ttl,
                    gen_before,
                )?;
                if !inserted {
                    return Ok(RequestFieldsResult {
                        approval_id,
                        approved: false,
                        granted_fields: Vec::new(),
                        ttl_seconds: 0,
                        reason: Some("thread was revoked while approval was pending".into()),
                    });
                }

                Ok(RequestFieldsResult {
                    approval_id,
                    approved: true,
                    granted_fields: filtered,
                    ttl_seconds: bounded_ttl,
                    reason: None,
                })
            }
            ApprovalDecision::Denied { reason } => Ok(RequestFieldsResult {
                approval_id,
                approved: false,
                granted_fields: Vec::new(),
                ttl_seconds: 0,
                reason: Some(reason),
            }),
        }
    }

    /// Hand off a Tier 3 `secretRef` URI to the configured [`SecretHandoffHook`].
    /// Never returns plaintext secret material or the raw `secretRef` URI to the caller.
    pub fn handoff_secret(
        &self,
        thread_id: &str,
        entity_id: &str,
        field_name: &str,
    ) -> Result<SecretHandoffReceipt, BrokerError> {
        validate_identifier("threadId", thread_id)?;
        validate_identifier("entityId", entity_id)?;
        validate_identifier("field", field_name)?;

        let hook = self.secret_handoff.as_ref().ok_or_else(|| {
            BrokerError::SecretHandoff("no secret handoff hook configured".into())
        })?;
        let profile = self.store.get(entity_id)?;
        let field = profile
            .fields
            .get(field_name)
            .ok_or_else(|| BrokerError::NotFound("field not found on entity".into()))?;
        if field.tier != FieldTier::SecretRef {
            return Err(BrokerError::InvalidArgument(format!(
                "field `{field_name}` on entity `{entity_id}` is not a secret_ref field"
            )));
        }
        let secret_ref = field.secret_ref.as_deref().ok_or_else(|| {
            BrokerError::Validation(format!("secret_ref field `{field_name}` missing URI"))
        })?;
        hook.handoff(thread_id, entity_id, field_name, secret_ref)
    }

    /// Insert a thread-scoped TTL grant directly into the monotonic grant cache.
    /// Per-field `ttlSeconds` caps are enforced for every granted field (M1).
    pub fn grant(
        &self,
        thread_id: &str,
        entity_id: &str,
        fields: &[String],
        ttl_seconds: u64,
    ) -> Result<(), BrokerError> {
        validate_identifier("threadId", thread_id)?;
        validate_identifier("entityId", entity_id)?;
        validate_ttl_seconds("ttlSeconds", ttl_seconds)?;

        let profile = self.store.get(entity_id)?;
        let mut to_grant: Vec<(String, u64)> = Vec::with_capacity(fields.len());
        for field_name in fields {
            validate_identifier("field", field_name)?;
            let field: &ProfileField = profile
                .fields
                .get(field_name)
                .ok_or_else(|| BrokerError::NotFound("field not found on entity".into()))?;
            if field.tier == FieldTier::SecretRef {
                return Err(BrokerError::DenyNeverPrint {
                    entity_id: entity_id.to_owned(),
                    field: field_name.clone(),
                });
            }
            if field.tier == FieldTier::GatedPii {
                let effective_ttl = ttl_seconds.min(EntityProfile::effective_ttl_seconds(field));
                to_grant.push((field_name.clone(), effective_ttl));
            }
        }

        let now = Instant::now();
        let mut state = self.state.lock().expect("grant cache lock");
        for (field, eff_ttl) in to_grant {
            state.grants.insert(
                GrantKey {
                    thread_id: thread_id.to_owned(),
                    entity_id: entity_id.to_owned(),
                    field,
                },
                now + Duration::from_secs(eff_ttl),
            );
        }
        Ok(())
    }

    /// Immediately revoke all active grants for `thread_id` and bump its revocation generation
    /// so any in-flight approvals captured before revocation are discarded (M2).
    pub fn revoke(&self, thread_id: &str) -> Result<usize, BrokerError> {
        validate_identifier("threadId", thread_id)?;
        let mut state = self.state.lock().expect("grant cache lock");
        let gen_entry = state
            .revoke_generations
            .entry(thread_id.to_owned())
            .or_insert(0);
        *gen_entry = gen_entry.saturating_add(1);
        let before = state.grants.len();
        state.grants.retain(|k, _| k.thread_id != thread_id);
        Ok(before - state.grants.len())
    }

    /// Return all stored entity profiles for Tier 1 startup context rendering.
    pub fn all_profiles(&self) -> Result<Vec<EntityProfile>, BrokerError> {
        self.store.list(None)
    }

    fn grant_if_generation_matches(
        &self,
        thread_id: &str,
        profile: &EntityProfile,
        fields: &[String],
        ttl_seconds: u64,
        expected_gen: u64,
    ) -> Result<bool, BrokerError> {
        let now = Instant::now();
        let mut state = self.state.lock().expect("grant cache lock");
        let current_gen = state
            .revoke_generations
            .get(thread_id)
            .copied()
            .unwrap_or(0);
        if current_gen != expected_gen {
            return Ok(false);
        }
        for field_name in fields {
            if let Some(field) = profile.fields.get(field_name)
                && field.tier == FieldTier::GatedPii
            {
                let effective_ttl = ttl_seconds.min(EntityProfile::effective_ttl_seconds(field));
                state.grants.insert(
                    GrantKey {
                        thread_id: thread_id.to_owned(),
                        entity_id: profile.entity_id.clone(),
                        field: field_name.clone(),
                    },
                    now + Duration::from_secs(effective_ttl),
                );
            }
        }
        Ok(true)
    }

    fn tier1_only_view(profile: &EntityProfile) -> EntityView {
        let mut fields = BTreeMap::new();
        for (key, field) in &profile.fields {
            if field.tier == FieldTier::Public {
                fields.insert(
                    key.clone(),
                    FieldView {
                        tier: FieldTier::Public,
                        value: field.value.clone(),
                        present: None,
                        redacted: false,
                        description: field.description.clone(),
                    },
                );
            }
        }
        EntityView {
            entity_id: profile.entity_id.clone(),
            kind: profile.kind,
            display_name: profile.display_name.clone(),
            aliases: profile.aliases.clone(),
            revision: profile.revision.clone(),
            fields,
        }
    }
}

/// Generate an unpredictable unique approval ID (`broker_req_<32 lowercase hex chars>`)
/// using OS cryptographic entropy.
fn generate_approval_id() -> Result<String, BrokerError> {
    let mut bytes = [0u8; 16];
    fill_os_random(&mut bytes)?;
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(format!("broker_req_{hex}"))
}

#[cfg(unix)]
fn fill_os_random(buf: &mut [u8]) -> Result<(), BrokerError> {
    use std::io::Read;
    let mut file = std::fs::File::open("/dev/urandom")
        .map_err(|_| BrokerError::Io("unable to open OS entropy source".into()))?;
    file.read_exact(buf)
        .map_err(|_| BrokerError::Io("unable to read OS entropy source".into()))?;
    Ok(())
}

#[cfg(not(unix))]
fn fill_os_random(buf: &mut [u8]) -> Result<(), BrokerError> {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut out = 0;
    while out < buf.len() {
        let s = RandomState::new().build_hasher().finish().to_le_bytes();
        let take = (buf.len() - out).min(s.len());
        buf[out..out + take].copy_from_slice(&s[..take]);
        out += take;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::InMemoryProfileStore;

    #[test]
    fn expired_grant_is_evicted_and_redacted() {
        let org = EntityProfile::from_json_str_strict(
            r#"{
                "schema": "agent-foundry.entity-profile.v1",
                "entityId": "exp-org",
                "kind": "organization",
                "displayName": "Expiry Org",
                "fields": {
                    "email": { "tier": "gated_pii", "value": "exp@acme.example" }
                }
            }"#,
        )
        .unwrap();
        let store = Arc::new(InMemoryProfileStore::from_profiles(vec![org]).unwrap());
        let engine = BrokerEngine::new(store);

        // Insert a grant that has already expired using checked_sub.
        let expired_at = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        {
            let mut state = engine.state.lock().expect("grant cache lock");
            state.grants.insert(
                GrantKey {
                    thread_id: "t-exp".into(),
                    entity_id: "exp-org".into(),
                    field: "email".into(),
                },
                expired_at,
            );
        }

        let view = engine.get_entity(Some("t-exp"), "exp-org", None).unwrap();
        assert!(view.fields["email"].redacted);
        assert!(view.fields["email"].value.is_none());
    }

    #[test]
    fn grant_enforces_per_field_ttl_cap() {
        let org = EntityProfile::from_json_str_strict(
            r#"{
                "schema": "agent-foundry.entity-profile.v1",
                "entityId": "cap-org",
                "kind": "organization",
                "displayName": "Cap Org",
                "fields": {
                    "short": { "tier": "gated_pii", "value": "s@acme.example", "ttlSeconds": 60 },
                    "long": { "tier": "gated_pii", "value": "l@acme.example", "ttlSeconds": 3600 }
                }
            }"#,
        )
        .unwrap();
        let store = Arc::new(InMemoryProfileStore::from_profiles(vec![org]).unwrap());
        let engine = BrokerEngine::new(store);
        let before = Instant::now();
        engine
            .grant("t-cap", "cap-org", &["short".into(), "long".into()], 3600)
            .unwrap();
        let state = engine.state.lock().unwrap();
        let short_exp = state.grants[&GrantKey {
            thread_id: "t-cap".into(),
            entity_id: "cap-org".into(),
            field: "short".into(),
        }];
        let long_exp = state.grants[&GrantKey {
            thread_id: "t-cap".into(),
            entity_id: "cap-org".into(),
            field: "long".into(),
        }];
        assert!(short_exp.duration_since(before) <= Duration::from_secs(65));
        assert!(long_exp.duration_since(before) >= Duration::from_secs(3595));
    }
}
