//! Core library for `agent-broker`: entity profile validation, tiered access policy engine,
//! thread-scoped TTL grant cache, and bounded startup context rendering.

pub mod engine;
pub mod error;
pub mod model;
pub mod namespace;
pub mod render;
pub mod traits;

pub use engine::{BrokerEngine, EntitySummary, EntityView, FieldView, RequestFieldsResult, WhoAmI};
pub use error::{BrokerError, redact_error_message};
pub use model::{
    DEFAULT_ALLOWED_SECRET_REF_SCHEMES, DEFAULT_GATED_TTL_SECONDS, ENTITY_PROFILE_SCHEMA_V1,
    EntityKind, EntityMetadata, EntityProfile, EntityRelationship, FieldTier,
    MAX_GATED_TTL_SECONDS, MAX_REASON_LEN, MAX_STORE_TOTAL_BYTES, MIN_GATED_TTL_SECONDS,
    ProfileField, ValidatorConfig, validate_entity_id, validate_field_key, validate_identifier,
    validate_reason, validate_ttl_seconds,
};
pub use namespace::{
    AllowedPrincipalsV1, AuthorizationGrant, CallerProvenance, DEFAULT_MAX_DELEGATION_DEPTH,
    MAX_CALLER_PROVENANCE_TTL_SECONDS, MAX_DELEGATION_DEPTH, MAX_GRANT_GENERATION,
    MAX_SHARED_READ_ONLY_REFS, MAX_TARGET_APP_ID_LEN, NamespaceAccessPolicy, NamespaceAction,
    NamespaceAuthorizer, PER_REQUEST_APPROVAL_POLICY, PROJECT_SECRET_NAMESPACE_SCHEMA_V1,
    ProjectSecretNamespaceV1, STANDING_PROJECT_ACCESS_POLICY, StandingNamespaceAuthorizer,
    validate_repository, validate_shared_read_only_ref, validate_target_app_id,
};
pub use render::{DEFAULT_MAX_STARTUP_BYTES, RenderFormat, render_startup_context};
pub use traits::{
    ApprovalDecision, ApprovalHook, ApprovalRequest, ApprovalSubject, ApprovalTarget,
    DenyAllApprovalHook, FileProfileStore, InMemoryGrantHook, InMemoryProfileStore, ProfileStore,
    SecretHandoffHook, SecretHandoffReceipt,
};
