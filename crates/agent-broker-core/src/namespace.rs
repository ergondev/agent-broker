//! Vendor-neutral project secret namespace definitions and fail-closed standing authorization.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::BrokerError;
use crate::model::{is_forbidden_text_char, validate_identifier};

/// Canonical schema identifier for `ProjectSecretNamespaceV1`.
pub const PROJECT_SECRET_NAMESPACE_SCHEMA_V1: &str = "agent-foundry.project-secret-namespace.v1";

/// Access policy identifier that permits standing project-orchestrator access.
pub const STANDING_PROJECT_ACCESS_POLICY: &str = "bootstrap_once_standing_project_access";

/// Access policy identifier that requires explicit approval on every request.
pub const PER_REQUEST_APPROVAL_POLICY: &str = "per_request_approval";

/// Default maximum delegation depth from the project orchestrator.
pub const DEFAULT_MAX_DELEGATION_DEPTH: u32 = 2;

/// Maximum permitted delegation depth from the project orchestrator (ADR §5.2).
pub const MAX_DELEGATION_DEPTH: u32 = 2;

/// Maximum permitted lifetime (seconds) for a short-lived [`CallerProvenance`] token.
pub const MAX_CALLER_PROVENANCE_TTL_SECONDS: u64 = 900;

/// Maximum length for target application identifiers (`appIdentifier` / `bundleId`).
pub const MAX_TARGET_APP_ID_LEN: usize = 128;

/// Maximum number of entries permitted in `sharedReadOnlyRefs`.
pub const MAX_SHARED_READ_ONLY_REFS: usize = 32;

/// Maximum permitted grant generation (`2^53 - 1`, IEEE-754 safe integer).
pub const MAX_GRANT_GENERATION: u64 = 9_007_199_254_740_991;

/// Maximum length for repository identifiers (`<org>/<repo>`).
pub const MAX_REPOSITORY_LEN: usize = 200;

/// Maximum length for namespace and secret reference strings.
pub const MAX_REF_LEN: usize = 512;

/// Action requested against a secret reference inside a project namespace.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamespaceAction {
    Read,
    Write,
    Rotate,
    /// Proxied broker operation scoped to a specific target application identifier.
    ProxyOperation {
        target_app_id: String,
    },
}

impl NamespaceAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Rotate => "rotate",
            Self::ProxyOperation { .. } => "proxy_operation",
        }
    }

    pub fn is_mutating(&self) -> bool {
        matches!(self, Self::Write | Self::Rotate)
    }

    pub fn target_app_id(&self) -> Option<&str> {
        match self {
            Self::ProxyOperation { target_app_id } => Some(target_app_id.as_str()),
            _ => None,
        }
    }
}

impl fmt::Display for NamespaceAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Access policy governing a [`ProjectSecretNamespaceV1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamespaceAccessPolicy {
    /// Standing access granted once bootstrapped to the owning project orchestrator.
    BootstrapOnceStandingProjectAccess,
    /// Explicit per-request approval required for every operation.
    PerRequestApproval,
}

impl NamespaceAccessPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BootstrapOnceStandingProjectAccess => STANDING_PROJECT_ACCESS_POLICY,
            Self::PerRequestApproval => PER_REQUEST_APPROVAL_POLICY,
        }
    }
}

impl fmt::Display for NamespaceAccessPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Allowed principal binding and delegation bounds for a [`ProjectSecretNamespaceV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AllowedPrincipalsV1 {
    pub orchestrator_project: String,
    pub inherit_to_delegated_workers: bool,
    pub max_delegation_depth: u32,
}

impl AllowedPrincipalsV1 {
    /// Validate delegation bounds consistency.
    pub fn validate(&self, repository: &str) -> Result<(), BrokerError> {
        validate_repository(&self.orchestrator_project)
            .map_err(|_| BrokerError::Forbidden("invalid orchestratorProject".into()))?;
        if self.orchestrator_project != repository {
            return Err(BrokerError::Forbidden(
                "orchestratorProject must equal repository".into(),
            ));
        }
        if self.max_delegation_depth > MAX_DELEGATION_DEPTH {
            return Err(BrokerError::Validation(format!(
                "maxDelegationDepth must be <= {MAX_DELEGATION_DEPTH}"
            )));
        }
        if !self.inherit_to_delegated_workers && self.max_delegation_depth != 0 {
            return Err(BrokerError::Validation(
                "maxDelegationDepth must be 0 when inheritToDelegatedWorkers is false".into(),
            ));
        }
        Ok(())
    }
}

/// Vendor-neutral project secret namespace configuration (`agent-foundry.project-secret-namespace.v1`).
///
/// `revoked` is store state and is skipped during serialization/deserialization so the wire
/// JSON strictly matches the canonical schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectSecretNamespaceV1 {
    pub schema_version: String,
    pub namespace: String,
    pub repository: String,
    pub access_policy: NamespaceAccessPolicy,
    pub allowed_principals: AllowedPrincipalsV1,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_read_only_refs: Vec<String>,
    pub grant_generation: u64,
    pub bootstrap_approval_id: String,
    #[serde(skip)]
    pub revoked: bool,
}

impl ProjectSecretNamespaceV1 {
    /// Expected canonical namespace prefix for a repository.
    pub fn expected_namespace(repository: &str) -> String {
        format!("app:{repository}")
    }

    /// Construct a new active standing-access namespace with default delegation depth (2).
    pub fn new_standing(
        repository: impl Into<String>,
        bootstrap_approval_id: impl Into<String>,
        shared_read_only_refs: Vec<String>,
    ) -> Self {
        let repository = repository.into();
        let namespace = Self::expected_namespace(&repository);
        Self {
            schema_version: PROJECT_SECRET_NAMESPACE_SCHEMA_V1.to_string(),
            namespace,
            allowed_principals: AllowedPrincipalsV1 {
                orchestrator_project: repository.clone(),
                inherit_to_delegated_workers: true,
                max_delegation_depth: DEFAULT_MAX_DELEGATION_DEPTH,
            },
            repository,
            access_policy: NamespaceAccessPolicy::BootstrapOnceStandingProjectAccess,
            shared_read_only_refs,
            grant_generation: 1,
            bootstrap_approval_id: bootstrap_approval_id.into(),
            revoked: false,
        }
    }

    /// Validate schema version, repository slug, namespace invariant, principals, and reference strings.
    pub fn validate(&self) -> Result<(), BrokerError> {
        if self.schema_version != PROJECT_SECRET_NAMESPACE_SCHEMA_V1 {
            return Err(BrokerError::Validation(format!(
                "unsupported schemaVersion; expected `{PROJECT_SECRET_NAMESPACE_SCHEMA_V1}`"
            )));
        }
        validate_repository(&self.repository)?;
        let expected_ns = Self::expected_namespace(&self.repository);
        if self.namespace != expected_ns {
            return Err(BrokerError::Validation(format!(
                "namespace must equal `{expected_ns}`"
            )));
        }
        self.allowed_principals.validate(&self.repository)?;
        validate_identifier("bootstrapApprovalId", &self.bootstrap_approval_id)?;
        if self.bootstrap_approval_id.contains("..") {
            return Err(BrokerError::Validation(
                "bootstrapApprovalId must not contain `..`".into(),
            ));
        }
        if self.grant_generation == 0 || self.grant_generation > MAX_GRANT_GENERATION {
            return Err(BrokerError::Validation(format!(
                "grantGeneration must be in 1..={MAX_GRANT_GENERATION}"
            )));
        }
        if self.shared_read_only_refs.len() > MAX_SHARED_READ_ONLY_REFS {
            return Err(BrokerError::Validation(format!(
                "sharedReadOnlyRefs must contain at most {MAX_SHARED_READ_ONLY_REFS} entries"
            )));
        }
        let mut seen = BTreeSet::new();
        for ref_name in &self.shared_read_only_refs {
            validate_shared_read_only_ref(ref_name)?;
            if !seen.insert(ref_name.as_str()) {
                return Err(BrokerError::Validation(
                    "duplicate entry in sharedReadOnlyRefs".into(),
                ));
            }
        }
        Ok(())
    }

    /// Increment `grant_generation`, immediately invalidating all prior standing tokens.
    pub fn rotate_generation(&mut self) -> Result<u64, BrokerError> {
        let next = self
            .grant_generation
            .checked_add(1)
            .ok_or_else(|| BrokerError::Validation("grantGeneration overflow".into()))?;
        if next > MAX_GRANT_GENERATION {
            return Err(BrokerError::Validation(format!(
                "grantGeneration must be in 1..={MAX_GRANT_GENERATION}"
            )));
        }
        self.grant_generation = next;
        Ok(self.grant_generation)
    }

    /// Revoke the namespace and increment `grant_generation` so prior tokens cannot replay.
    ///
    /// Sets `revoked = true` before incrementing `grant_generation` so a generation overflow
    /// cannot leave the namespace active.
    pub fn revoke(&mut self) -> Result<u64, BrokerError> {
        self.revoked = true;
        self.rotate_generation()
    }

    /// Return `true` if `secret_ref` exactly matches a listed `sharedReadOnlyRefs` entry
    /// (`org:<org>/<name>`) or is a direct/nested child key under it (`org:<org>/<name>/<key>`).
    pub fn is_shared_read_only(&self, secret_ref: &str) -> bool {
        self.shared_read_only_refs.iter().any(|entry| {
            secret_ref == entry
                || secret_ref
                    .strip_prefix(entry.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    /// Return `true` if `secret_ref` is strictly equal to `app:<repository>` or a child key
    /// under `app:<repository>/<key>`.
    pub fn is_owned_app_ref(&self, secret_ref: &str) -> bool {
        secret_ref == self.namespace
            || secret_ref
                .strip_prefix(self.namespace.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Verified provenance metadata for an incoming namespace access request.
///
/// **Precondition:** Cryptographic signature and issuer verification of the caller token MUST
/// be performed by the transport/caller layer before constructing [`CallerProvenance`] and
/// passing it to [`NamespaceAuthorizer::authorize`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CallerProvenance {
    pub caller_id: String,
    pub orchestrator_project: String,
    pub thread_id: String,
    pub delegation_depth: u32,
    pub grant_generation: u64,
    /// Required Unix epoch timestamp (seconds) after which this provenance expires.
    pub expires_at: u64,
}

impl CallerProvenance {
    /// Validate caller provenance fields before authorization evaluation.
    ///
    /// Empty or malformed `orchestratorProject` returns [`BrokerError::Forbidden`] (403)
    /// so authorization always fails closed on untrusted caller identity.
    pub fn validate(&self) -> Result<(), BrokerError> {
        validate_identifier("callerId", &self.caller_id)?;
        if self.caller_id.contains("..") {
            return Err(BrokerError::Validation(
                "callerId must not contain `..`".into(),
            ));
        }
        validate_identifier("threadId", &self.thread_id)?;
        if self.thread_id.contains("..") {
            return Err(BrokerError::Validation(
                "threadId must not contain `..`".into(),
            ));
        }
        validate_repository(&self.orchestrator_project)
            .map_err(|_| BrokerError::Forbidden("invalid or empty orchestratorProject".into()))?;
        if self.expires_at == 0 {
            return Err(BrokerError::Forbidden(
                "caller provenance expiresAt must be non-zero".into(),
            ));
        }
        Ok(())
    }
}

/// Decision returned by a [`NamespaceAuthorizer`] when access is permitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizationGrant {
    pub repository: String,
    pub namespace: String,
    pub secret_ref: String,
    pub action: NamespaceAction,
    pub grant_generation: u64,
    pub read_only: bool,
    pub principal: String,
    pub thread_id: String,
    pub issued_at: u64,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_app_id: Option<String>,
}

/// Trait enforcing project-scoped standing authorization over secret namespaces.
///
/// **Freshness requirement:** Callers MUST load a fresh, uncached
/// [`ProjectSecretNamespaceV1`] record immediately before calling
/// [`NamespaceAuthorizer::authorize`] so revocation and `grantGeneration`
/// rotations take effect immediately without stale cache windows.
pub trait NamespaceAuthorizer: Send + Sync {
    /// Authorize `caller` to perform `action` on `secret_ref` within `namespace` at time `now`
    /// (Unix epoch seconds).
    ///
    /// Implementations must fail closed (deny by default) and return [`BrokerError::Forbidden`]
    /// for any unauthorized cross-project, expired, revoked, stale-generation, depth-exceeded,
    /// unlisted-ref, or read-only mutation request.
    fn authorize(
        &self,
        namespace: &ProjectSecretNamespaceV1,
        caller: &CallerProvenance,
        secret_ref: &str,
        action: NamespaceAction,
        now: u64,
    ) -> Result<AuthorizationGrant, BrokerError>;
}

/// Default fail-closed authorizer implementing standing project-orchestrator access rules,
/// `proxy_only` raw-read blocking, and target application identifier binding.
#[derive(Debug, Default, Clone)]
pub struct StandingNamespaceAuthorizer {
    /// Secret references (or prefixes) that must never be returned via plain `Read`.
    /// Any reference ending in `_ASC_API_KEY_P8_BASE64` is also unconditionally proxy-only.
    pub proxy_only_refs: BTreeSet<String>,
    /// Authorised target application identifiers (`appIdentifier` / `bundleId`) per
    /// `app:<org>/<repo>` namespace.
    pub allowed_app_identifiers: BTreeMap<String, BTreeSet<String>>,
}

impl StandingNamespaceAuthorizer {
    /// Construct an authorizer with no extra registered `proxy_only` refs or target bindings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a secret reference (or parent prefix) as `proxy_only` so raw `Read` is denied.
    pub fn with_proxy_only_ref(mut self, secret_ref: impl Into<String>) -> Self {
        self.proxy_only_refs.insert(secret_ref.into());
        self
    }

    /// Bind an authorised target application identifier to a specific `app:<org>/<repo>` namespace.
    pub fn with_allowed_app_identifier(
        mut self,
        namespace: impl Into<String>,
        app_identifier: impl Into<String>,
    ) -> Self {
        self.allowed_app_identifiers
            .entry(namespace.into())
            .or_default()
            .insert(app_identifier.into());
        self
    }

    /// Return `true` if `secret_ref` is unconditionally `proxy_only` (any segment ending in
    /// `_ASC_API_KEY_P8_BASE64`, or matching, descending from, or being an ancestor of a
    /// registered `proxy_only_refs` entry).
    pub fn is_proxy_only_ref(&self, secret_ref: &str) -> bool {
        if secret_ref
            .split('/')
            .any(|segment| segment.ends_with("_ASC_API_KEY_P8_BASE64"))
        {
            return true;
        }
        self.proxy_only_refs.iter().any(|entry| {
            secret_ref == entry
                || secret_ref
                    .strip_prefix(entry.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
                || entry
                    .strip_prefix(secret_ref)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    /// Convenience helper for authorising a `proxy_only` operation bound to `target_app_id`.
    pub fn authorize_proxy_operation(
        &self,
        namespace: &ProjectSecretNamespaceV1,
        caller: &CallerProvenance,
        secret_ref: &str,
        target_app_id: &str,
        now: u64,
    ) -> Result<AuthorizationGrant, BrokerError> {
        self.authorize(
            namespace,
            caller,
            secret_ref,
            NamespaceAction::ProxyOperation {
                target_app_id: target_app_id.to_owned(),
            },
            now,
        )
    }
}

impl NamespaceAuthorizer for StandingNamespaceAuthorizer {
    fn authorize(
        &self,
        namespace: &ProjectSecretNamespaceV1,
        caller: &CallerProvenance,
        secret_ref: &str,
        action: NamespaceAction,
        now: u64,
    ) -> Result<AuthorizationGrant, BrokerError> {
        namespace.validate()?;
        caller.validate()?;

        // Reject malformed or non-canonical secret refs fail-closed.
        let parsed_ref = parse_canonical_secret_ref(secret_ref)?;

        if caller.expires_at <= now {
            return Err(BrokerError::Forbidden(
                "caller provenance has expired".into(),
            ));
        }

        if caller.expires_at > now.saturating_add(MAX_CALLER_PROVENANCE_TTL_SECONDS) {
            return Err(BrokerError::Forbidden(format!(
                "caller provenance lifetime exceeds maximum {MAX_CALLER_PROVENANCE_TTL_SECONDS}s"
            )));
        }

        if namespace.revoked {
            return Err(BrokerError::Forbidden(format!(
                "namespace `{}` has been revoked",
                namespace.namespace
            )));
        }

        if namespace.access_policy != NamespaceAccessPolicy::BootstrapOnceStandingProjectAccess {
            return Err(BrokerError::Forbidden(format!(
                "namespace `{}` accessPolicy does not grant standing project access",
                namespace.namespace
            )));
        }

        if caller.orchestrator_project != namespace.repository {
            return Err(BrokerError::Forbidden("cross-project access denied".into()));
        }

        if !namespace.allowed_principals.inherit_to_delegated_workers && caller.delegation_depth > 0
        {
            return Err(BrokerError::Forbidden(
                "delegated worker access is disabled for this namespace".into(),
            ));
        }

        if caller.delegation_depth > namespace.allowed_principals.max_delegation_depth {
            return Err(BrokerError::Forbidden(format!(
                "delegation depth {} exceeds maxDelegationDepth {}",
                caller.delegation_depth, namespace.allowed_principals.max_delegation_depth
            )));
        }

        if caller.grant_generation != namespace.grant_generation {
            return Err(BrokerError::Forbidden(format!(
                "stale grantGeneration {}: active generation is {}",
                caller.grant_generation, namespace.grant_generation
            )));
        }

        // Plain reads on the namespace root or on proxy_only refs (including ancestors and
        // descendants, such as raw Apple .p8 keys) are always forbidden.
        if action == NamespaceAction::Read {
            if secret_ref == namespace.namespace {
                return Err(BrokerError::Forbidden(
                    "raw read on the namespace root is denied; target a specific non-proxy_only secretRef".into(),
                ));
            }
            if self.is_proxy_only_ref(secret_ref) {
                return Err(BrokerError::Forbidden(
                    "raw read is denied for proxy_only secretRef".into(),
                ));
            }
        }

        // Proxied operations must bind to an authorised target_app_id for this namespace.
        let target_app_id = match &action {
            NamespaceAction::ProxyOperation { target_app_id } => {
                validate_target_app_id(target_app_id)?;
                let authorised = self
                    .allowed_app_identifiers
                    .get(&namespace.namespace)
                    .is_some_and(|set| set.contains(target_app_id.as_str()));
                if !authorised {
                    return Err(BrokerError::Forbidden(
                        "target_app_id is not authorized for this namespace".into(),
                    ));
                }
                Some(target_app_id.clone())
            }
            _ => None,
        };

        // Deny by default: secret_ref MUST either be strictly under `app:<repository>`
        // or match a listed `sharedReadOnlyRefs` entry (`org:<org>/<name>` or child key).
        let read_only = match parsed_ref.scheme {
            RefScheme::App => {
                if !namespace.is_owned_app_ref(secret_ref) {
                    return Err(BrokerError::Forbidden(
                        "secretRef is outside the authorized project namespace".into(),
                    ));
                }
                false
            }
            RefScheme::Org => {
                if !namespace.is_shared_read_only(secret_ref) {
                    return Err(BrokerError::Forbidden(
                        "org secretRef is not listed in sharedReadOnlyRefs".into(),
                    ));
                }
                if action.is_mutating() {
                    return Err(BrokerError::Forbidden(format!(
                        "sharedReadOnlyRef does not permit `{action}` operations"
                    )));
                }
                true
            }
        };

        Ok(AuthorizationGrant {
            repository: namespace.repository.clone(),
            namespace: namespace.namespace.clone(),
            secret_ref: secret_ref.to_owned(),
            action,
            grant_generation: namespace.grant_generation,
            read_only,
            principal: caller.caller_id.clone(),
            thread_id: caller.thread_id.clone(),
            issued_at: now,
            expires_at: caller.expires_at,
            target_app_id,
        })
    }
}

/// Validate a target application identifier (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`, no `..`).
pub fn validate_target_app_id(value: &str) -> Result<(), BrokerError> {
    if value.is_empty() || value.len() > MAX_TARGET_APP_ID_LEN {
        return Err(BrokerError::Forbidden(format!(
            "target_app_id length must be 1..={MAX_TARGET_APP_ID_LEN} bytes"
        )));
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(BrokerError::Forbidden(
            "target_app_id must start with an ASCII letter or digit".into(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(BrokerError::Forbidden(
            "target_app_id contains forbidden characters".into(),
        ));
    }
    if value.contains("..") {
        return Err(BrokerError::Forbidden(
            "target_app_id must not contain `..` traversal".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefScheme {
    App,
    Org,
}

struct ParsedSecretRef {
    scheme: RefScheme,
}

/// Validate a repository identifier of the form `<org>/<repo>` (lowercase ASCII).
pub fn validate_repository(value: &str) -> Result<(), BrokerError> {
    if value.is_empty() || value.len() > MAX_REPOSITORY_LEN {
        return Err(BrokerError::Validation(format!(
            "repository length must be 1..={MAX_REPOSITORY_LEN} bytes"
        )));
    }
    if value
        .chars()
        .any(|c| is_forbidden_text_char(c) || c.is_whitespace())
    {
        return Err(BrokerError::Validation(
            "repository contains forbidden control, bidi, zero-width, or whitespace characters"
                .into(),
        ));
    }
    let Some((org, repo)) = value.split_once('/') else {
        return Err(BrokerError::Validation(
            "repository must have the form `<org>/<repo>`".into(),
        ));
    };
    if org.is_empty() || repo.is_empty() || repo.contains('/') {
        return Err(BrokerError::Validation(
            "repository must contain exactly one `/` with non-empty org and repo".into(),
        ));
    }
    if !is_valid_lowercase_org(org) || !is_valid_lowercase_name(repo) {
        return Err(BrokerError::Validation(
            "repository segments must be lowercase ASCII without traversal".into(),
        ));
    }
    Ok(())
}

/// Validate a `sharedReadOnlyRefs` entry: strict two-segment `org:<org>/<name>`.
///
/// Rejects `app:*` references, uppercase scheme/org/name, trailing `/`, empty segments,
/// `.` / `..`, percent-encoding, non-ASCII/homoglyphs, and zero-width/bidi characters.
pub fn validate_shared_read_only_ref(value: &str) -> Result<(), BrokerError> {
    check_ref_common("sharedReadOnlyRefs", value)?;
    let Some(rest) = value.strip_prefix("org:") else {
        return Err(BrokerError::Validation(
            "sharedReadOnlyRefs entries must use lowercase `org:<org>/<name>` format".into(),
        ));
    };
    let Some((org, name)) = rest.split_once('/') else {
        return Err(BrokerError::Validation(
            "sharedReadOnlyRefs entry must have the form `org:<org>/<name>`".into(),
        ));
    };
    if name.contains('/') {
        return Err(BrokerError::Validation(
            "sharedReadOnlyRefs entry must contain exactly two segments `org:<org>/<name>`".into(),
        ));
    }
    if !is_valid_lowercase_org(org) || !is_valid_lowercase_name(name) {
        return Err(BrokerError::Validation(
            "sharedReadOnlyRefs segments must be lowercase ASCII without traversal".into(),
        ));
    }
    Ok(())
}

fn parse_canonical_secret_ref(value: &str) -> Result<ParsedSecretRef, BrokerError> {
    check_ref_common("secretRef", value)?;
    let (scheme, rest) = if let Some(rest) = value.strip_prefix("app:") {
        (RefScheme::App, rest)
    } else if let Some(rest) = value.strip_prefix("org:") {
        (RefScheme::Org, rest)
    } else {
        return Err(BrokerError::Forbidden(
            "secretRef must use lowercase `app:` or `org:` scheme".into(),
        ));
    };

    if rest.starts_with('/') || rest.ends_with('/') {
        return Err(BrokerError::Forbidden(
            "secretRef must not have leading or trailing `/`".into(),
        ));
    }

    let mut segments = rest.split('/');
    let org = segments
        .next()
        .ok_or_else(|| BrokerError::Forbidden("secretRef missing org segment".into()))?;
    let name = segments
        .next()
        .ok_or_else(|| BrokerError::Forbidden("secretRef missing namespace/name segment".into()))?;

    if !is_valid_lowercase_org(org) || !is_valid_lowercase_name(name) {
        return Err(BrokerError::Forbidden(
            "secretRef org and namespace segments must be lowercase ASCII without traversal".into(),
        ));
    }

    for key_seg in segments {
        if !is_valid_key_segment(key_seg) {
            return Err(BrokerError::Forbidden(
                "secretRef key segment contains forbidden characters or traversal".into(),
            ));
        }
    }

    Ok(ParsedSecretRef { scheme })
}

fn check_ref_common(label: &str, value: &str) -> Result<(), BrokerError> {
    if value.is_empty() || value.len() > MAX_REF_LEN {
        return Err(BrokerError::Validation(format!(
            "{label} length must be 1..={MAX_REF_LEN} bytes"
        )));
    }
    if !value.is_ascii() {
        return Err(BrokerError::Validation(format!(
            "{label} must contain only ASCII characters"
        )));
    }
    if value
        .chars()
        .any(|c| is_forbidden_text_char(c) || c.is_whitespace())
    {
        return Err(BrokerError::Validation(format!(
            "{label} contains forbidden control, bidi, zero-width, or whitespace characters"
        )));
    }
    if value.contains(['@', '?', '#', '%', '\\']) {
        return Err(BrokerError::Validation(format!(
            "{label} must not contain userinfo, query, fragment, percent-encoding, or backslash characters"
        )));
    }
    if value.contains("..") {
        return Err(BrokerError::Validation(format!(
            "{label} must not contain `..` traversal"
        )));
    }
    Ok(())
}

fn is_valid_lowercase_org(seg: &str) -> bool {
    !seg.is_empty()
        && seg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_valid_lowercase_name(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.contains("..")
        && !seg.starts_with('.')
        && seg.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
}

fn is_valid_key_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.contains("..")
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_767_225_600; // 2026-01-01T00:00:00Z
    const FUTURE: u64 = NOW + 600;

    fn sample_namespace() -> ProjectSecretNamespaceV1 {
        ProjectSecretNamespaceV1::new_standing(
            "acme/widgets",
            "apr-bootstrap-001",
            vec!["org:acme/apple-distribution-cert".to_string()],
        )
    }

    fn sample_caller(project: &str, depth: u32, generation: u64) -> CallerProvenance {
        CallerProvenance {
            caller_id: "orch-worker-1".to_string(),
            orchestrator_project: project.to_string(),
            thread_id: "thr-123".to_string(),
            delegation_depth: depth,
            grant_generation: generation,
            expires_at: FUTURE,
        }
    }

    #[test]
    fn allows_standing_project_access_within_depth_limit() {
        let authz = StandingNamespaceAuthorizer::default();
        let ns = sample_namespace();
        let caller = sample_caller("acme/widgets", 2, 1);

        let grant = authz
            .authorize(
                &ns,
                &caller,
                "app:acme/widgets/play-key",
                NamespaceAction::Read,
                NOW,
            )
            .unwrap();
        assert_eq!(grant.repository, "acme/widgets");
        assert_eq!(grant.grant_generation, 1);
        assert_eq!(grant.principal, "orch-worker-1");
        assert_eq!(grant.thread_id, "thr-123");
        assert_eq!(grant.issued_at, NOW);
        assert_eq!(grant.expires_at, FUTURE);
        assert_eq!(grant.target_app_id, None);
        assert!(!grant.read_only);

        let root_read_err = authz
            .authorize(&ns, &caller, "app:acme/widgets", NamespaceAction::Read, NOW)
            .unwrap_err();
        assert!(matches!(root_read_err, BrokerError::Forbidden(_)));

        let ro_grant = authz
            .authorize(
                &ns,
                &caller,
                "org:acme/apple-distribution-cert",
                NamespaceAction::Read,
                NOW,
            )
            .unwrap();
        assert!(ro_grant.read_only);

        let ro_child_grant = authz
            .authorize(
                &ns,
                &caller,
                "org:acme/apple-distribution-cert/APPLE_DISTRIBUTION_CERT_P12_BASE64",
                NamespaceAction::Read,
                NOW,
            )
            .unwrap();
        assert!(ro_child_grant.read_only);
    }

    #[test]
    fn denies_raw_read_on_proxy_only_refs_and_enforces_target_app_id() {
        let authz = StandingNamespaceAuthorizer::new()
            .with_proxy_only_ref("app:acme/widgets/apple-signing/asc-key")
            .with_allowed_app_identifier("app:acme/widgets", "com.acme.widgets");
        let ns = sample_namespace();
        let caller = sample_caller("acme/widgets", 0, 1);

        // Raw read on *_ASC_API_KEY_P8_BASE64 is always forbidden.
        let err = authz
            .authorize(
                &ns,
                &caller,
                "app:acme/widgets/WIDGETS_ASC_API_KEY_P8_BASE64",
                NamespaceAction::Read,
                NOW,
            )
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));

        // Raw read on a child of an unregistered *_ASC_API_KEY_P8_BASE64 ref is forbidden.
        let err = authz
            .authorize(
                &ns,
                &caller,
                "app:acme/widgets/WIDGETS_ASC_API_KEY_P8_BASE64/raw",
                NamespaceAction::Read,
                NOW,
            )
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));

        // Raw read on the namespace root is forbidden.
        let err = authz
            .authorize(&ns, &caller, "app:acme/widgets", NamespaceAction::Read, NOW)
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));

        // Raw read on a parent of a registered proxy_only ref is forbidden.
        let err = authz
            .authorize(
                &ns,
                &caller,
                "app:acme/widgets/apple-signing",
                NamespaceAction::Read,
                NOW,
            )
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));

        // Raw read on explicitly registered proxy_only ref and its children is forbidden.
        let err = authz
            .authorize(
                &ns,
                &caller,
                "app:acme/widgets/apple-signing/asc-key/raw",
                NamespaceAction::Read,
                NOW,
            )
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));

        // Proxied operation with exact authorised target_app_id succeeds and records audit field.
        let grant = authz
            .authorize_proxy_operation(
                &ns,
                &caller,
                "app:acme/widgets/WIDGETS_ASC_API_KEY_P8_BASE64",
                "com.acme.widgets",
                NOW,
            )
            .unwrap();
        assert_eq!(grant.target_app_id.as_deref(), Some("com.acme.widgets"));
        assert_eq!(grant.expires_at, FUTURE);

        // Mismatched or malformed target_app_id is forbidden.
        for bad_target in ["com.acme.other", "com.acme/*", "com.acme..widgets", ""] {
            let err = authz
                .authorize_proxy_operation(
                    &ns,
                    &caller,
                    "app:acme/widgets/WIDGETS_ASC_API_KEY_P8_BASE64",
                    bad_target,
                    NOW,
                )
                .unwrap_err();
            assert!(
                matches!(err, BrokerError::Forbidden(_)),
                "expected Forbidden for target_app_id={bad_target:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn allows_write_and_rotate_on_project_owned_refs() {
        let authz = StandingNamespaceAuthorizer::default();
        let ns = sample_namespace();
        let caller = sample_caller("acme/widgets", 0, 1);

        assert!(
            authz
                .authorize(
                    &ns,
                    &caller,
                    "app:acme/widgets/api-key",
                    NamespaceAction::Write,
                    NOW,
                )
                .is_ok()
        );
        assert!(
            authz
                .authorize(
                    &ns,
                    &caller,
                    "app:acme/widgets/api-key",
                    NamespaceAction::Rotate,
                    NOW,
                )
                .is_ok()
        );
    }

    #[test]
    fn denies_by_default_cross_project_and_unlisted_refs() {
        let authz = StandingNamespaceAuthorizer::default();
        let ns = sample_namespace();
        let caller = sample_caller("acme/widgets", 0, 1);

        for ref_name in [
            "app:acme/other-repo/api-key",
            "app:acme/widgets-extra/api-key",
            "org:acme/other-cert",
            "org:acme/apple-distribution-cert-v2",
            "org:other/apple-distribution-cert",
        ] {
            let err = authz
                .authorize(&ns, &caller, ref_name, NamespaceAction::Read, NOW)
                .unwrap_err();
            assert!(
                matches!(err, BrokerError::Forbidden(_)),
                "expected Forbidden for {ref_name}, got {err:?}"
            );
        }
    }

    #[test]
    fn denies_mutating_shared_read_only_org_cert_and_child_key() {
        let authz = StandingNamespaceAuthorizer::default();
        let ns = sample_namespace();
        let caller = sample_caller("acme/widgets", 0, 1);

        for ref_name in [
            "org:acme/apple-distribution-cert",
            "org:acme/apple-distribution-cert/APPLE_DISTRIBUTION_CERT_P12_BASE64",
        ] {
            for action in [NamespaceAction::Write, NamespaceAction::Rotate] {
                let err = authz
                    .authorize(&ns, &caller, ref_name, action.clone(), NOW)
                    .unwrap_err();
                assert!(
                    matches!(err, BrokerError::Forbidden(_)),
                    "expected Forbidden for {action} on {ref_name}"
                );
            }
        }
    }

    #[test]
    fn rejects_non_canonical_and_traversal_secret_refs() {
        let authz = StandingNamespaceAuthorizer::default();
        let ns = sample_namespace();
        let caller = sample_caller("acme/widgets", 0, 1);

        for bad in [
            "app:acme/widgets/",
            "app:acme/widgets//key",
            "app:acme/widgets/./key",
            "app:acme/widgets/../other/key",
            "app:acme/widgets/%2e%2e/other/key",
            "app:acme/widgets/%2E%2E/other/key",
            "APP:acme/widgets/key",
            "ORG:acme/apple-distribution-cert",
            "org:ACME/apple-distribution-cert",
            "org:acme/apple-distribution-cert/",
            "app:\u{0430}cme/widgets/key",  // Cyrillic 'а'
            "app:acme/widgets/key\u{200B}", // zero-width space
            "app:acme/widgets/key\u{202E}", // bidi override
        ] {
            assert!(
                authz
                    .authorize(&ns, &caller, bad, NamespaceAction::Read, NOW)
                    .is_err(),
                "expected secretRef to be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_invalid_caller_id_and_empty_orchestrator_project() {
        let authz = StandingNamespaceAuthorizer::default();
        let ns = sample_namespace();

        let mut bad_proj = sample_caller("", 0, 1);
        let err = authz
            .authorize(
                &ns,
                &bad_proj,
                "app:acme/widgets/k",
                NamespaceAction::Read,
                NOW,
            )
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));

        bad_proj.orchestrator_project = "not-a-repo".to_string();
        let err = authz
            .authorize(
                &ns,
                &bad_proj,
                "app:acme/widgets/k",
                NamespaceAction::Read,
                NOW,
            )
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));

        for bad_id in [
            "worker..1",
            "worker%2e1",
            "worker\u{200B}1",
            "\u{0430}gent",
            "worker\u{202E}",
        ] {
            let mut c = sample_caller("acme/widgets", 0, 1);
            c.caller_id = bad_id.to_string();
            assert!(
                authz
                    .authorize(&ns, &c, "app:acme/widgets/k", NamespaceAction::Read, NOW)
                    .is_err(),
                "expected callerId to be rejected: {bad_id:?}"
            );
        }
    }

    #[test]
    fn denies_expired_and_overlong_caller_provenance() {
        let authz = StandingNamespaceAuthorizer::default();
        let ns = sample_namespace();
        let mut caller = sample_caller("acme/widgets", 0, 1);
        caller.expires_at = NOW;

        let err = authz
            .authorize(
                &ns,
                &caller,
                "app:acme/widgets/k",
                NamespaceAction::Read,
                NOW,
            )
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));

        caller.expires_at = NOW - 1;
        let err = authz
            .authorize(
                &ns,
                &caller,
                "app:acme/widgets/k",
                NamespaceAction::Read,
                NOW,
            )
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));

        // Non-short-lived provenance tokens (> now + 900s or u64::MAX) must be rejected.
        for bad_exp in [NOW + MAX_CALLER_PROVENANCE_TTL_SECONDS + 1, u64::MAX] {
            caller.expires_at = bad_exp;
            let err = authz
                .authorize(
                    &ns,
                    &caller,
                    "app:acme/widgets/k",
                    NamespaceAction::Read,
                    NOW,
                )
                .unwrap_err();
            assert!(
                matches!(err, BrokerError::Forbidden(_)),
                "expected Forbidden for expires_at={bad_exp}"
            );
        }
    }

    #[test]
    fn denies_cross_project_caller_with_forbidden() {
        let authz = StandingNamespaceAuthorizer::default();
        let ns = sample_namespace();
        let caller = sample_caller("acme/other-repo", 0, 1);

        let err = authz
            .authorize(
                &ns,
                &caller,
                "app:acme/widgets/api-key",
                NamespaceAction::Read,
                NOW,
            )
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));
        assert_eq!(err.code(), "FORBIDDEN");
    }

    #[test]
    fn denies_delegation_depth_exceeded_and_caps_max_depth() {
        let authz = StandingNamespaceAuthorizer::default();
        let mut ns = sample_namespace();
        let caller = sample_caller("acme/widgets", 3, 1);

        let err = authz
            .authorize(
                &ns,
                &caller,
                "app:acme/widgets/api-key",
                NamespaceAction::Read,
                NOW,
            )
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));

        assert_eq!(MAX_DELEGATION_DEPTH, 2);
        ns.allowed_principals.max_delegation_depth = MAX_DELEGATION_DEPTH + 1;
        assert!(ns.validate().is_err());

        ns.allowed_principals.max_delegation_depth = 1;
        ns.allowed_principals.inherit_to_delegated_workers = false;
        assert!(ns.validate().is_err());
    }

    #[test]
    fn denies_per_request_approval_policy() {
        let authz = StandingNamespaceAuthorizer::default();
        let mut ns = sample_namespace();
        ns.access_policy = NamespaceAccessPolicy::PerRequestApproval;
        let caller = sample_caller("acme/widgets", 0, 1);

        let err = authz
            .authorize(
                &ns,
                &caller,
                "app:acme/widgets/api-key",
                NamespaceAction::Read,
                NOW,
            )
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));
    }

    #[test]
    fn denies_stale_generation_after_rotation_and_revocation() {
        let authz = StandingNamespaceAuthorizer::default();
        let mut ns = sample_namespace();
        let old_caller = sample_caller("acme/widgets", 1, 1);

        let next_gen = ns.rotate_generation().unwrap();
        assert_eq!(next_gen, 2);

        let err = authz
            .authorize(
                &ns,
                &old_caller,
                "app:acme/widgets/api-key",
                NamespaceAction::Read,
                NOW,
            )
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));

        let active_caller = sample_caller("acme/widgets", 1, 2);
        assert!(
            authz
                .authorize(
                    &ns,
                    &active_caller,
                    "app:acme/widgets/api-key",
                    NamespaceAction::Read,
                    NOW,
                )
                .is_ok()
        );

        let revoked_gen = ns.revoke().unwrap();
        assert_eq!(revoked_gen, 3);
        let post_revoke_caller = sample_caller("acme/widgets", 0, 3);
        let err = authz
            .authorize(
                &ns,
                &post_revoke_caller,
                "app:acme/widgets/api-key",
                NamespaceAction::Read,
                NOW,
            )
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));
    }

    #[test]
    fn rejects_app_refs_in_shared_read_only_refs() {
        let mut ns = sample_namespace();
        ns.shared_read_only_refs = vec!["app:acme/other".to_string()];
        assert!(ns.validate().is_err());

        ns.shared_read_only_refs = vec!["org:acme/cert/child".to_string()];
        assert!(ns.validate().is_err());

        ns.shared_read_only_refs = vec!["ORG:acme/cert".to_string()];
        assert!(ns.validate().is_err());
    }

    #[test]
    fn serde_matches_agent_foundry_schema_v1_and_skips_revoked() {
        let mut ns = sample_namespace();
        let json = serde_json::to_value(&ns).unwrap();
        assert_eq!(
            json["schemaVersion"],
            "agent-foundry.project-secret-namespace.v1"
        );
        assert_eq!(
            json["accessPolicy"],
            "bootstrap_once_standing_project_access"
        );
        assert_eq!(
            json["allowedPrincipals"]["orchestratorProject"],
            "acme/widgets"
        );
        assert_eq!(json["allowedPrincipals"]["inheritToDelegatedWorkers"], true);
        assert_eq!(json["allowedPrincipals"]["maxDelegationDepth"], 2);
        assert_eq!(json["bootstrapApprovalId"], "apr-bootstrap-001");
        assert!(json.get("revoked").is_none());

        let roundtrip: ProjectSecretNamespaceV1 = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(roundtrip, ns);

        // Even when revoked == true, wire JSON must never include `revoked`.
        ns.revoke().unwrap();
        let revoked_json = serde_json::to_value(&ns).unwrap();
        assert!(revoked_json.get("revoked").is_none());

        // Injecting `revoked` on the wire must be rejected by deny_unknown_fields.
        let mut injected = json;
        injected["revoked"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<ProjectSecretNamespaceV1>(injected).is_err());
    }

    #[test]
    fn rejects_invalid_namespace_invariant() {
        let mut ns = sample_namespace();
        ns.namespace = "app:acme/wrong".to_string();
        assert!(ns.validate().is_err());

        let authz = StandingNamespaceAuthorizer::default();
        let caller = sample_caller("acme/widgets", 0, 1);
        assert!(
            authz
                .authorize(
                    &ns,
                    &caller,
                    "app:acme/widgets/api-key",
                    NamespaceAction::Read,
                    NOW,
                )
                .is_err()
        );
    }
}
