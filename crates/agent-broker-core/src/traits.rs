//! Pluggable storage, approval, and secret handoff traits plus default implementations.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::error::BrokerError;
use crate::model::{
    DEFAULT_GATED_TTL_SECONDS, EntityKind, EntityProfile, MAX_PROFILE_BYTES, validate_identifier,
    validate_ttl_seconds,
};

/// Maximum number of JSON profile files read from a single store directory.
pub const MAX_STORE_FILES: usize = 1024;

/// Pluggable read-only profile store.
pub trait ProfileStore: Send + Sync {
    /// Load all entities from the store, optionally filtered by kind.
    fn list(&self, kind_filter: Option<EntityKind>) -> Result<Vec<EntityProfile>, BrokerError>;

    /// Load a single entity profile by `entity_id`.
    fn get(&self, entity_id: &str) -> Result<EntityProfile, BrokerError>;
}

/// Directory-backed JSON profile store with bounded reads, symlink rejection, and path-traversal protection.
#[derive(Debug, Clone)]
pub struct FileProfileStore {
    root: PathBuf,
}

impl FileProfileStore {
    /// Open a profile store directory after canonicalizing and verifying it is a directory.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, BrokerError> {
        let p = path.as_ref();
        if p.as_os_str().is_empty() {
            return Err(BrokerError::UnsafePath(
                "store path must not be empty".into(),
            ));
        }
        let meta = fs::symlink_metadata(p)
            .map_err(|err| BrokerError::Io(format!("unable to stat store directory: {err}")))?;
        if meta.file_type().is_symlink() {
            return Err(BrokerError::UnsafePath(
                "store root directory must not be a symlink".into(),
            ));
        }
        if !meta.is_dir() {
            return Err(BrokerError::UnsafePath(
                "store path is not a directory".into(),
            ));
        }
        let canonical = fs::canonicalize(p).map_err(|err| {
            BrokerError::Io(format!("unable to canonicalize store directory: {err}"))
        })?;
        Ok(Self { root: canonical })
    }

    /// Return the canonical store root directory path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Read and strictly validate a single JSON profile file with bounded size and symlink checks.
    pub fn load_file(path: &Path) -> Result<EntityProfile, BrokerError> {
        let meta = fs::symlink_metadata(path)
            .map_err(|err| BrokerError::Io(format!("unable to stat profile file: {err}")))?;
        if meta.file_type().is_symlink() {
            return Err(BrokerError::UnsafePath(format!(
                "refusing to follow symlink profile file `{}`",
                path.display()
            )));
        }
        if !meta.is_file() {
            return Err(BrokerError::UnsafePath(format!(
                "profile path `{}` is not a regular file",
                path.display()
            )));
        }
        if meta.len() > MAX_PROFILE_BYTES as u64 {
            return Err(BrokerError::SizeLimit(format!(
                "profile file `{}` exceeds maximum size of {MAX_PROFILE_BYTES} bytes",
                path.display()
            )));
        }
        let file = fs::File::open(path)
            .map_err(|err| BrokerError::Io(format!("unable to open profile file: {err}")))?;
        let mut buf = String::new();
        let mut limited = file.take((MAX_PROFILE_BYTES as u64) + 1);
        limited
            .read_to_string(&mut buf)
            .map_err(|err| BrokerError::Io(format!("unable to read profile file: {err}")))?;
        if buf.len() > MAX_PROFILE_BYTES {
            return Err(BrokerError::SizeLimit(format!(
                "profile file `{}` exceeds maximum size of {MAX_PROFILE_BYTES} bytes",
                path.display()
            )));
        }
        EntityProfile::from_json_str_strict(&buf)
    }

    fn load_all_checked(&self) -> Result<BTreeMap<String, EntityProfile>, BrokerError> {
        let mut entries: Vec<PathBuf> = Vec::new();
        let read_dir = fs::read_dir(&self.root)
            .map_err(|err| BrokerError::Io(format!("unable to list store directory: {err}")))?;
        for entry in read_dir {
            let entry = entry
                .map_err(|err| BrokerError::Io(format!("error reading store entry: {err}")))?;
            let file_type = entry
                .file_type()
                .map_err(|err| BrokerError::Io(format!("error inspecting store entry: {err}")))?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if file_type.is_symlink() {
                return Err(BrokerError::UnsafePath(format!(
                    "refusing to follow symlink `{}` in store",
                    path.display()
                )));
            }
            if !file_type.is_file() {
                continue;
            }
            // Verify path remains strictly inside root with no parent traversal components.
            let rel = path
                .strip_prefix(&self.root)
                .map_err(|_| BrokerError::UnsafePath("profile entry escaped store root".into()))?;
            if rel
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
            {
                return Err(BrokerError::UnsafePath(
                    "profile entry contains traversal component".into(),
                ));
            }
            entries.push(path);
            if entries.len() > MAX_STORE_FILES {
                return Err(BrokerError::SizeLimit(format!(
                    "store exceeds maximum of {MAX_STORE_FILES} JSON profile files"
                )));
            }
        }
        entries.sort();

        let mut map = BTreeMap::new();
        for path in entries {
            let profile = Self::load_file(&path)?;
            if let Some(existing) = map.insert(profile.entity_id.clone(), profile) {
                return Err(BrokerError::Validation(format!(
                    "duplicate entityId `{}` across store files",
                    existing.entity_id
                )));
            }
        }
        Ok(map)
    }
}

impl ProfileStore for FileProfileStore {
    fn list(&self, kind_filter: Option<EntityKind>) -> Result<Vec<EntityProfile>, BrokerError> {
        let map = self.load_all_checked()?;
        let mut items: Vec<EntityProfile> = map
            .into_values()
            .filter(|p| kind_filter.is_none_or(|k| p.kind == k))
            .collect();
        items.sort_by(|a, b| a.entity_id.cmp(&b.entity_id));
        Ok(items)
    }

    fn get(&self, entity_id: &str) -> Result<EntityProfile, BrokerError> {
        validate_identifier("entityId", entity_id)?;
        let map = self.load_all_checked()?;
        map.get(entity_id)
            .cloned()
            .ok_or_else(|| BrokerError::NotFound(entity_id.to_owned()))
    }
}

/// In-memory profile store useful for embedding and tests.
#[derive(Debug, Default, Clone)]
pub struct InMemoryProfileStore {
    profiles: BTreeMap<String, EntityProfile>,
}

impl InMemoryProfileStore {
    /// Construct a store from validated profiles.
    pub fn from_profiles(profiles: Vec<EntityProfile>) -> Result<Self, BrokerError> {
        let mut map = BTreeMap::new();
        for profile in profiles {
            profile.validate()?;
            if map.contains_key(&profile.entity_id) {
                return Err(BrokerError::Validation(format!(
                    "duplicate entityId `{}`",
                    profile.entity_id
                )));
            }
            map.insert(profile.entity_id.clone(), profile);
        }
        Ok(Self { profiles: map })
    }
}

impl ProfileStore for InMemoryProfileStore {
    fn list(&self, kind_filter: Option<EntityKind>) -> Result<Vec<EntityProfile>, BrokerError> {
        let mut items: Vec<EntityProfile> = self
            .profiles
            .values()
            .filter(|p| kind_filter.is_none_or(|k| p.kind == k))
            .cloned()
            .collect();
        items.sort_by(|a, b| a.entity_id.cmp(&b.entity_id));
        Ok(items)
    }

    fn get(&self, entity_id: &str) -> Result<EntityProfile, BrokerError> {
        validate_identifier("entityId", entity_id)?;
        self.profiles
            .get(entity_id)
            .cloned()
            .ok_or_else(|| BrokerError::NotFound(entity_id.to_owned()))
    }
}

/// Structured approval request compatible with `agent-resource.approval-contract.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    /// Contract schema version (always `1`).
    pub schema_version: u32,
    /// Stable approval identifier (`[A-Za-z0-9_-]{1,128}`).
    pub approval_id: String,
    /// Action kind (`access_grant` for Tier 2 PII access).
    pub action: String,
    /// Grant scope (`same_thread`).
    pub grant_scope: String,
    /// Human-readable request title.
    pub title: String,
    /// Human-readable request summary.
    pub summary: String,
    /// Caller-supplied justification.
    pub reason: String,
    /// Subject metadata containing the requesting thread ID.
    pub subject: ApprovalSubject,
    /// Target entity, requested field names, and requested TTL.
    pub target: ApprovalTarget,
}

/// Subject block for an [`ApprovalRequest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalSubject {
    pub thread: String,
}

/// Target block for an [`ApprovalRequest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalTarget {
    pub entity_id: String,
    pub fields: Vec<String>,
    pub requested_ttl_seconds: u64,
}

/// Outcome returned by an [`ApprovalHook`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    /// Approved with the granted field subset and bounded TTL.
    Approved {
        fields: Vec<String>,
        ttl_seconds: u64,
    },
    /// Denied with a non-sensitive explanation.
    Denied { reason: String },
}

/// Pluggable approval hook invoked when an agent requests Tier 2 (`gated_pii`) fields without an active grant.
pub trait ApprovalHook: Send + Sync {
    /// Evaluate a structured approval request and return whether access is granted.
    fn request_approval(&self, req: &ApprovalRequest) -> Result<ApprovalDecision, BrokerError>;
}

/// Fail-closed default approval hook that denies all Tier 2 access requests.
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyAllApprovalHook;

impl ApprovalHook for DenyAllApprovalHook {
    fn request_approval(&self, req: &ApprovalRequest) -> Result<ApprovalDecision, BrokerError> {
        Ok(ApprovalDecision::Denied {
            reason: format!(
                "no approval backend configured for gated_pii request on entity `{}`",
                req.target.entity_id
            ),
        })
    }
}

/// Test/embedding approval hook that approves only explicitly pre-authorized `(entity_id, field)` pairs.
#[derive(Debug, Default)]
pub struct InMemoryGrantHook {
    allowed: Mutex<BTreeMap<String, BTreeSet<String>>>,
    default_ttl_seconds: u64,
}

impl InMemoryGrantHook {
    /// Create a new empty hook with the default TTL (`900` seconds).
    pub fn new() -> Self {
        Self {
            allowed: Mutex::new(BTreeMap::new()),
            default_ttl_seconds: DEFAULT_GATED_TTL_SECONDS,
        }
    }

    /// Pre-authorize a field on an entity for future approval requests.
    pub fn allow(&self, entity_id: &str, field: &str) {
        let mut guard = self.allowed.lock().expect("in-memory grant lock");
        guard
            .entry(entity_id.to_owned())
            .or_default()
            .insert(field.to_owned());
    }
}

impl ApprovalHook for InMemoryGrantHook {
    fn request_approval(&self, req: &ApprovalRequest) -> Result<ApprovalDecision, BrokerError> {
        let ttl = if req.target.requested_ttl_seconds == 0 {
            self.default_ttl_seconds
        } else {
            req.target.requested_ttl_seconds
        };
        validate_ttl_seconds("requested_ttl_seconds", ttl)?;

        let guard = self.allowed.lock().expect("in-memory grant lock");
        let Some(allowed_fields) = guard.get(&req.target.entity_id) else {
            return Ok(ApprovalDecision::Denied {
                reason: format!("entity `{}` not pre-authorized", req.target.entity_id),
            });
        };
        let granted: Vec<String> = req
            .target
            .fields
            .iter()
            .filter(|f| allowed_fields.contains(f.as_str()))
            .cloned()
            .collect();
        if granted.is_empty() {
            return Ok(ApprovalDecision::Denied {
                reason: format!(
                    "no requested fields pre-authorized on entity `{}`",
                    req.target.entity_id
                ),
            });
        }
        Ok(ApprovalDecision::Approved {
            fields: granted,
            ttl_seconds: ttl,
        })
    }
}

/// Result of handing off a Tier 3 opaque `secretRef` to an external cryptographic authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretHandoffReceipt {
    pub handoff_id: String,
    pub authority: String,
}

/// Optional trait for handing off Tier 3 `secretRef` pointers to an external cryptographic authority
/// without ever returning plaintext secrets to the agent.
pub trait SecretHandoffHook: Send + Sync {
    /// Deliver an opaque `secretRef` URI on behalf of `thread_id` and return an opaque receipt.
    fn handoff(
        &self,
        thread_id: &str,
        entity_id: &str,
        field: &str,
        secret_ref: &str,
    ) -> Result<SecretHandoffReceipt, BrokerError>;
}
