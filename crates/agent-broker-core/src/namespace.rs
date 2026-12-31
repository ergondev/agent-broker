//! Vendor-neutral project secret namespace definitions and fail-closed standing authorization.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::BrokerError;

/// Canonical schema identifier for `ProjectSecretNamespaceV1`.
pub const PROJECT_SECRET_NAMESPACE_SCHEMA_V1: &str = "agent-broker.project-secret-namespace.v1";

/// Access policy identifier that permits standing project-orchestrator access.
pub const STANDING_PROJECT_ACCESS_POLICY: &str = "bootstrap_once_standing_project_access";

/// Default maximum delegation depth from the project orchestrator.
pub const DEFAULT_MAX_DELEGATION_DEPTH: u32 = 2;

/// Maximum length for repository identifiers (`<org>/<repo>`).
pub const MAX_REPOSITORY_LEN: usize = 256;

/// Maximum length for namespace and secret reference strings.
pub const MAX_REF_LEN: usize = 512;

/// Action requested against a secret reference inside a project namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamespaceAction {
    Read,
    Write,
    Rotate,
}

impl NamespaceAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Rotate => "rotate",
        }
    }

    pub fn is_mutating(self) -> bool {
        matches!(self, Self::Write | Self::Rotate)
    }
}

impl fmt::Display for NamespaceAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Access policy governing a [`ProjectSecretNamespaceV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamespaceAccessPolicy {
    /// Standing access granted once bootstrapped to the owning project orchestrator.
    BootstrapOnceStandingProjectAccess,
    /// Explicit deny-all / manual-only policy.
    ExplicitApprovalOnly,
}

impl NamespaceAccessPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::BootstrapOnceStandingProjectAccess => STANDING_PROJECT_ACCESS_POLICY,
            Self::ExplicitApprovalOnly => "explicit_approval_only",
        }
    }
}

impl fmt::Display for NamespaceAccessPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Vendor-neutral project secret namespace configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectSecretNamespaceV1 {
    pub schema_version: String,
    pub repository: String,
    pub namespace: String,
    pub access_policy: String,
    #[serde(default = "default_max_delegation_depth")]
    pub max_delegation_depth: u32,
    pub grant_generation: u64,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_read_only_refs: Vec<String>,
}

fn default_max_delegation_depth() -> u32 {
    DEFAULT_MAX_DELEGATION_DEPTH
}

impl ProjectSecretNamespaceV1 {
    /// Expected canonical namespace prefix for a repository.
    pub fn expected_namespace(repository: &str) -> String {
        format!("app:{repository}")
    }

    /// Construct a new active standing-access namespace with default delegation depth (2).
    pub fn new_standing(repository: impl Into<String>, shared_read_only_refs: Vec<String>) -> Self {
        let repository = repository.into();
        let namespace = Self::expected_namespace(&repository);
        Self {
            schema_version: PROJECT_SECRET_NAMESPACE_SCHEMA_V1.to_string(),
            repository,
            namespace,
            access_policy: STANDING_PROJECT_ACCESS_POLICY.to_string(),
            max_delegation_depth: DEFAULT_MAX_DELEGATION_DEPTH,
            grant_generation: 1,
            revoked: false,
            shared_read_only_refs,
        }
    }

    /// Validate schema version, repository slug, namespace invariant, and reference strings.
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
        if self.access_policy.trim().is_empty() || self.access_policy.chars().any(char::is_control)
        {
            return Err(BrokerError::Validation(
                "accessPolicy must be non-empty and contain no control characters".into(),
            ));
        }
        if self.grant_generation == 0 {
            return Err(BrokerError::Validation(
                "grantGeneration must be >= 1".into(),
            ));
        }
        let mut seen = BTreeSet::new();
        for ref_name in &self.shared_read_only_refs {
            validate_ref_name("sharedReadOnlyRefs", ref_name)?;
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
        self.grant_generation = self
            .grant_generation
            .checked_add(1)
            .ok_or_else(|| BrokerError::Validation("grantGeneration overflow".into()))?;
        Ok(self.grant_generation)
    }

    /// Revoke the namespace and increment `grant_generation` so prior tokens cannot replay.
    pub fn revoke(&mut self) -> Result<u64, BrokerError> {
        self.revoked = true;
        self.rotate_generation()
    }

    /// Return `true` if `secret_ref` is listed as a shared read-only reference.
    pub fn is_shared_read_only(&self, secret_ref: &str) -> bool {
        self.shared_read_only_refs
            .iter()
            .any(|r| r == secret_ref)
    }
}

/// Verified provenance metadata for an incoming namespace access request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CallerProvenance {
    pub caller_id: String,
    pub orchestrator_project: String,
    pub delegation_depth: u32,
    pub grant_generation: u64,
}

impl CallerProvenance {
    /// Validate caller provenance fields before authorization evaluation.
    pub fn validate(&self) -> Result<(), BrokerError> {
        if self.caller_id.trim().is_empty() || self.caller_id.chars().any(char::is_control) {
            return Err(BrokerError::Validation(
                "callerId must be non-empty and contain no control characters".into(),
            ));
        }
        validate_repository(&self.orchestrator_project)?;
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
}

/// Trait enforcing project-scoped standing authorization over secret namespaces.
pub trait NamespaceAuthorizer: Send + Sync {
    /// Authorize `caller` to perform `action` on `secret_ref` within `namespace`.
    ///
    /// Implementations must fail closed and return [`BrokerError::Forbidden`] for any
    /// unauthorized cross-project, revoked, stale-generation, depth-exceeded, or
    /// read-only mutation request.
    fn authorize(
        &self,
        namespace: &ProjectSecretNamespaceV1,
        caller: &CallerProvenance,
        secret_ref: &str,
        action: NamespaceAction,
    ) -> Result<AuthorizationGrant, BrokerError>;
}

/// Default fail-closed authorizer implementing standing project-orchestrator access rules.
#[derive(Debug, Default, Clone, Copy)]
pub struct StandingNamespaceAuthorizer;

impl NamespaceAuthorizer for StandingNamespaceAuthorizer {
    fn authorize(
        &self,
        namespace: &ProjectSecretNamespaceV1,
        caller: &CallerProvenance,
        secret_ref: &str,
        action: NamespaceAction,
    ) -> Result<AuthorizationGrant, BrokerError> {
        namespace.validate()?;
        caller.validate()?;
        validate_ref_name("secretRef", secret_ref)?;

        if namespace.revoked {
            return Err(BrokerError::Forbidden(format!(
                "namespace `{}` has been revoked",
                namespace.namespace
            )));
        }

        if namespace.access_policy != STANDING_PROJECT_ACCESS_POLICY {
            return Err(BrokerError::Forbidden(format!(
                "namespace `{}` accessPolicy does not grant standing project access",
                namespace.namespace
            )));
        }

        if caller.orchestrator_project != namespace.repository {
            return Err(BrokerError::Forbidden(format!(
                "cross-project access denied: caller project `{}` cannot access `{}`",
                caller.orchestrator_project, namespace.repository
            )));
        }

        if caller.delegation_depth > namespace.max_delegation_depth {
            return Err(BrokerError::Forbidden(format!(
                "delegation depth {} exceeds maxDelegationDepth {}",
                caller.delegation_depth, namespace.max_delegation_depth
            )));
        }

        if caller.grant_generation != namespace.grant_generation {
            return Err(BrokerError::Forbidden(format!(
                "stale grantGeneration {}: active generation is {}",
                caller.grant_generation, namespace.grant_generation
            )));
        }

        let is_shared_ro = namespace.is_shared_read_only(secret_ref);
        if is_shared_ro && action.is_mutating() {
            return Err(BrokerError::Forbidden(format!(
                "sharedReadOnlyRef `{secret_ref}` does not permit `{action}` operations"
            )));
        }

        Ok(AuthorizationGrant {
            repository: namespace.repository.clone(),
            namespace: namespace.namespace.clone(),
            secret_ref: secret_ref.to_owned(),
            action,
            grant_generation: namespace.grant_generation,
            read_only: is_shared_ro,
        })
    }
}

/// Validate a repository identifier of the form `<org>/<repo>`.
pub fn validate_repository(value: &str) -> Result<(), BrokerError> {
    if value.is_empty() || value.len() > MAX_REPOSITORY_LEN {
        return Err(BrokerError::Validation(format!(
            "repository length must be 1..={MAX_REPOSITORY_LEN} bytes"
        )));
    }
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(BrokerError::Validation(
            "repository contains forbidden control or whitespace characters".into(),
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
    let valid_part = |part: &str| {
        !part.starts_with('.')
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !valid_part(org) || !valid_part(repo) {
        return Err(BrokerError::Validation(
            "repository segments contain forbidden characters".into(),
        ));
    }
    Ok(())
}

fn validate_ref_name(label: &str, value: &str) -> Result<(), BrokerError> {
    if value.is_empty() || value.len() > MAX_REF_LEN {
        return Err(BrokerError::Validation(format!(
            "{label} length must be 1..={MAX_REF_LEN} bytes"
        )));
    }
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(BrokerError::Validation(format!(
            "{label} contains forbidden control or whitespace characters"
        )));
    }
    if value.contains(['@', '?', '#']) {
        return Err(BrokerError::Validation(format!(
            "{label} must not contain userinfo, query, or fragment characters"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_namespace() -> ProjectSecretNamespaceV1 {
        ProjectSecretNamespaceV1::new_standing(
            "acme/widgets",
            vec!["org:acme/apple-distribution-cert".to_string()],
        )
    }

    fn sample_caller(project: &str, depth: u32, generation: u64) -> CallerProvenance {
        CallerProvenance {
            caller_id: "orch-worker-1".to_string(),
            orchestrator_project: project.to_string(),
            delegation_depth: depth,
            grant_generation: generation,
        }
    }

    #[test]
    fn allows_standing_project_access_within_depth_limit() {
        let authz = StandingNamespaceAuthorizer;
        let ns = sample_namespace();
        let caller = sample_caller("acme/widgets", 2, 1);

        let grant = authz
            .authorize(&ns, &caller, "app:acme/widgets/play-key", NamespaceAction::Read)
            .unwrap();
        assert_eq!(grant.repository, "acme/widgets");
        assert_eq!(grant.grant_generation, 1);
        assert!(!grant.read_only);

        let ro_grant = authz
            .authorize(
                &ns,
                &caller,
                "org:acme/apple-distribution-cert",
                NamespaceAction::Read,
            )
            .unwrap();
        assert!(ro_grant.read_only);
    }

    #[test]
    fn allows_write_and_rotate_on_project_owned_refs() {
        let authz = StandingNamespaceAuthorizer;
        let ns = sample_namespace();
        let caller = sample_caller("acme/widgets", 0, 1);

        assert!(authz
            .authorize(
                &ns,
                &caller,
                "app:acme/widgets/api-key",
                NamespaceAction::Write
            )
            .is_ok());
        assert!(authz
            .authorize(
                &ns,
                &caller,
                "app:acme/widgets/api-key",
                NamespaceAction::Rotate
            )
            .is_ok());
    }

    #[test]
    fn denies_cross_project_caller_with_forbidden() {
        let authz = StandingNamespaceAuthorizer;
        let ns = sample_namespace();
        let caller = sample_caller("acme/other-repo", 0, 1);

        let err = authz
            .authorize(&ns, &caller, "app:acme/widgets/api-key", NamespaceAction::Read)
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));
        assert_eq!(err.code(), "FORBIDDEN");
    }

    #[test]
    fn denies_delegation_depth_exceeded() {
        let authz = StandingNamespaceAuthorizer;
        let ns = sample_namespace();
        let caller = sample_caller("acme/widgets", 3, 1);

        let err = authz
            .authorize(&ns, &caller, "app:acme/widgets/api-key", NamespaceAction::Read)
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));
    }

    #[test]
    fn denies_mutating_shared_read_only_org_cert() {
        let authz = StandingNamespaceAuthorizer;
        let ns = sample_namespace();
        let caller = sample_caller("acme/widgets", 0, 1);

        for action in [NamespaceAction::Write, NamespaceAction::Rotate] {
            let err = authz
                .authorize(&ns, &caller, "org:acme/apple-distribution-cert", action)
                .unwrap_err();
            assert!(
                matches!(err, BrokerError::Forbidden(_)),
                "expected Forbidden for {action}"
            );
        }
    }

    #[test]
    fn denies_wrong_access_policy() {
        let authz = StandingNamespaceAuthorizer;
        let mut ns = sample_namespace();
        ns.access_policy = "explicit_approval_only".to_string();
        let caller = sample_caller("acme/widgets", 0, 1);

        let err = authz
            .authorize(&ns, &caller, "app:acme/widgets/api-key", NamespaceAction::Read)
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));
    }

    #[test]
    fn denies_stale_generation_after_rotation_and_revocation() {
        let authz = StandingNamespaceAuthorizer;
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
            )
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));

        let active_caller = sample_caller("acme/widgets", 1, 2);
        assert!(authz
            .authorize(
                &ns,
                &active_caller,
                "app:acme/widgets/api-key",
                NamespaceAction::Read
            )
            .is_ok());

        let revoked_gen = ns.revoke().unwrap();
        assert_eq!(revoked_gen, 3);
        let post_revoke_caller = sample_caller("acme/widgets", 0, 3);
        let err = authz
            .authorize(
                &ns,
                &post_revoke_caller,
                "app:acme/widgets/api-key",
                NamespaceAction::Read,
            )
            .unwrap_err();
        assert!(matches!(err, BrokerError::Forbidden(_)));
    }

    #[test]
    fn rejects_invalid_namespace_invariant() {
        let mut ns = sample_namespace();
        ns.namespace = "app:acme/wrong".to_string();
        assert!(ns.validate().is_err());

        let authz = StandingNamespaceAuthorizer;
        let caller = sample_caller("acme/widgets", 0, 1);
        assert!(authz
            .authorize(&ns, &caller, "app:acme/widgets/api-key", NamespaceAction::Read)
            .is_err());
    }
}
