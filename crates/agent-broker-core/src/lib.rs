//! Core library for `agent-broker`: entity profile validation, tiered access policy engine,
//! thread-scoped TTL grant cache, and bounded startup context rendering.

pub mod engine;
pub mod error;
pub mod model;
pub mod render;
pub mod traits;

pub use engine::{BrokerEngine, EntitySummary, EntityView, FieldView, RequestFieldsResult, WhoAmI};
pub use error::{BrokerError, redact_error_message};
pub use model::{
    DEFAULT_GATED_TTL_SECONDS, ENTITY_PROFILE_SCHEMA_V1, EntityKind, EntityProfile, FieldTier,
    MAX_GATED_TTL_SECONDS, MIN_GATED_TTL_SECONDS, ProfileField, validate_identifier,
    validate_ttl_seconds,
};
pub use render::{DEFAULT_MAX_STARTUP_BYTES, RenderFormat, render_startup_context};
pub use traits::{
    ApprovalDecision, ApprovalHook, ApprovalRequest, ApprovalSubject, ApprovalTarget,
    DenyAllApprovalHook, FileProfileStore, InMemoryGrantHook, InMemoryProfileStore, ProfileStore,
    SecretHandoffHook, SecretHandoffReceipt,
};
