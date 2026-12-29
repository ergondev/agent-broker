//! Policy evaluation and thread-scoped monotonic TTL grant cache.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::BrokerError;
use crate::model::{
    DEFAULT_GATED_TTL_SECONDS, EntityKind, EntityProfile, FieldTier, ProfileField,
    validate_identifier, validate_ttl_seconds,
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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldView {
    pub tier: FieldTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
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

/// Core policy engine combining a [`ProfileStore`], [`ApprovalHook`], optional [`SecretHandoffHook`],
/// and a thread-scoped TTL grant cache backed by monotonic `Instant` expiry.
pub struct BrokerEngine {
    store: Arc<dyn ProfileStore>,
    approval: Arc<dyn ApprovalHook>,
    secret_handoff: Option<Arc<dyn SecretHandoffHook>>,
    grants: Mutex<BTreeMap<GrantKey, Instant>>,
    approval_seq: AtomicU64,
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
            grants: Mutex::new(BTreeMap::new()),
            approval_seq: AtomicU64::new(1),
        }
    }

    /// Return Tier 1 `organization` and `person` (self) summaries.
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
            .or_else(|| all.iter().find(|p| p.kind == EntityKind::Person))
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
    /// - Tier 3 (`secret_ref`) fields NEVER return plaintext values; only opaque `secretRef` metadata is returned.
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
        let mut grants = self.grants.lock().expect("grant cache lock");
        grants.retain(|_, exp| *exp > now);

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
                    secret_ref: None,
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
                        grants.get(&gk).is_some_and(|exp| *exp > now)
                    });
                    if granted {
                        FieldView {
                            tier: FieldTier::GatedPii,
                            value: field.value.clone(),
                            secret_ref: None,
                            redacted: false,
                            description: field.description.clone(),
                        }
                    } else {
                        FieldView {
                            tier: FieldTier::GatedPii,
                            value: None,
                            secret_ref: None,
                            redacted: true,
                            description: field.description.clone(),
                        }
                    }
                }
                FieldTier::SecretRef => FieldView {
                    tier: FieldTier::SecretRef,
                    value: None,
                    secret_ref: field.secret_ref.clone(),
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
        if fields.is_empty() {
            return Err(BrokerError::InvalidArgument(
                "at least one field must be requested".into(),
            ));
        }

        let profile = self.store.get(entity_id)?;
        let mut gated_to_request = Vec::new();
        let mut min_effective_ttl = ttl_seconds.unwrap_or(DEFAULT_GATED_TTL_SECONDS);
        validate_ttl_seconds("ttlSeconds", min_effective_ttl)?;

        for field_name in fields {
            validate_identifier("field", field_name)?;
            let field = profile.fields.get(field_name).ok_or_else(|| {
                BrokerError::NotFound(format!("field `{field_name}` on entity `{entity_id}`"))
            })?;
            match field.tier {
                FieldTier::SecretRef => {
                    return Err(BrokerError::DenyNeverPrint {
                        entity_id: entity_id.to_owned(),
                        field: field_name.clone(),
                    });
                }
                FieldTier::GatedPii => {
                    let cap = EntityProfile::effective_ttl_seconds(field);
                    if cap < min_effective_ttl {
                        min_effective_ttl = cap;
                    }
                    gated_to_request.push(field_name.clone());
                }
                FieldTier::Public => {}
            }
        }

        let seq = self.approval_seq.fetch_add(1, Ordering::Relaxed);
        let approval_id = format!("broker_req_{seq}");

        if gated_to_request.is_empty() {
            return Ok(RequestFieldsResult {
                approval_id,
                approved: true,
                granted_fields: Vec::new(),
                ttl_seconds: 0,
                reason: Some("requested fields are public and already readable".into()),
            });
        }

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
                let bounded_ttl = ttl_seconds.min(min_effective_ttl);
                self.grant(thread_id, entity_id, &approved_fields, bounded_ttl)?;
                Ok(RequestFieldsResult {
                    approval_id,
                    approved: true,
                    granted_fields: approved_fields,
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
    /// Never returns plaintext secret material.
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
        let field = profile.fields.get(field_name).ok_or_else(|| {
            BrokerError::NotFound(format!("field `{field_name}` on entity `{entity_id}`"))
        })?;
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
        let mut to_grant = Vec::with_capacity(fields.len());
        for field_name in fields {
            validate_identifier("field", field_name)?;
            let field: &ProfileField = profile.fields.get(field_name).ok_or_else(|| {
                BrokerError::NotFound(format!("field `{field_name}` on entity `{entity_id}`"))
            })?;
            if field.tier == FieldTier::SecretRef {
                return Err(BrokerError::DenyNeverPrint {
                    entity_id: entity_id.to_owned(),
                    field: field_name.clone(),
                });
            }
            if field.tier == FieldTier::GatedPii {
                to_grant.push(field_name.clone());
            }
        }

        let expiry = Instant::now() + Duration::from_secs(ttl_seconds);
        let mut grants = self.grants.lock().expect("grant cache lock");
        for field in to_grant {
            grants.insert(
                GrantKey {
                    thread_id: thread_id.to_owned(),
                    entity_id: entity_id.to_owned(),
                    field,
                },
                expiry,
            );
        }
        Ok(())
    }

    /// Immediately revoke all active grants for `thread_id`.
    pub fn revoke(&self, thread_id: &str) -> Result<usize, BrokerError> {
        validate_identifier("threadId", thread_id)?;
        let mut grants = self.grants.lock().expect("grant cache lock");
        let before = grants.len();
        grants.retain(|k, _| k.thread_id != thread_id);
        Ok(before - grants.len())
    }

    /// Return all stored entity profiles for Tier 1 startup context rendering.
    pub fn all_profiles(&self) -> Result<Vec<EntityProfile>, BrokerError> {
        self.store.list(None)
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
                        secret_ref: None,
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
