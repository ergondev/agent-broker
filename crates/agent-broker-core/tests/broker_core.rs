use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use agent_broker_core::{
    BrokerEngine, BrokerError, DEFAULT_GATED_TTL_SECONDS, DenyAllApprovalHook, EntityKind,
    EntityProfile, FieldTier, FileProfileStore, InMemoryGrantHook, InMemoryProfileStore,
    ProfileStore, RenderFormat, SecretHandoffHook, SecretHandoffReceipt, render_startup_context,
};

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "agent-broker-test-{prefix}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn sample_org_json() -> &'static str {
    r#"{
        "schema": "agent-foundry.entity-profile.v1",
        "entityId": "acme-widgets",
        "kind": "organization",
        "displayName": "Acme Widgets",
        "aliases": ["acme"],
        "revision": "rev-1",
        "isSelf": true,
        "fields": {
            "domain": { "tier": "public", "value": "acme.example" },
            "billingEmail": { "tier": "gated_pii", "value": "billing@acme.example", "ttlSeconds": 300 },
            "apiToken": { "tier": "secret_ref", "secretRef": "vault://acme/prod/api-token" }
        }
    }"#
}

fn sample_person_json() -> &'static str {
    r#"{
        "schema": "agent-foundry.entity-profile.v1",
        "entityId": "alice-operator",
        "kind": "person",
        "displayName": "Alice Operator",
        "isSelf": true,
        "fields": {
            "role": { "tier": "public", "value": "Engineering Lead" },
            "personalPhone": { "tier": "gated_pii", "value": "+1-555-0100" }
        }
    }"#
}

#[test]
fn rejects_duplicate_json_keys() {
    let raw = r#"{
        "schema": "agent-foundry.entity-profile.v1",
        "entityId": "dup",
        "entityId": "dup2",
        "kind": "brand",
        "displayName": "Dup Brand",
        "fields": {}
    }"#;
    let err = EntityProfile::from_json_str_strict(raw).unwrap_err();
    assert!(matches!(err, BrokerError::DuplicateKey(k) if k == "entityId"));
}

#[test]
fn rejects_control_chars_and_newlines_in_ids_and_secret_ref() {
    let bad_id = r#"{
        "schema": "agent-foundry.entity-profile.v1",
        "entityId": "bad\nid",
        "kind": "customer",
        "displayName": "Bad",
        "fields": {}
    }"#;
    assert!(EntityProfile::from_json_str_strict(bad_id).is_err());

    let bad_ref = r#"{
        "schema": "agent-foundry.entity-profile.v1",
        "entityId": "good-id",
        "kind": "customer",
        "displayName": "Good",
        "fields": {
            "tok": { "tier": "secret_ref", "secretRef": "vault://a\rb" }
        }
    }"#;
    assert!(EntityProfile::from_json_str_strict(bad_ref).is_err());
}

#[test]
fn rejects_plaintext_value_on_secret_ref_tier() {
    let raw = r#"{
        "schema": "agent-foundry.entity-profile.v1",
        "entityId": "leak-attempt",
        "kind": "workspace",
        "displayName": "Leak Attempt",
        "fields": {
            "apiKey": {
                "tier": "secret_ref",
                "secretRef": "vault://acme/key",
                "value": "plaintext-should-fail"
            }
        }
    }"#;
    let err = EntityProfile::from_json_str_strict(raw).unwrap_err();
    assert!(matches!(err, BrokerError::Validation(_)));
}

#[test]
fn enforces_gated_pii_ttl_bounds_and_default() {
    let profile = EntityProfile::from_json_str_strict(sample_person_json()).unwrap();
    let phone = profile.fields.get("personalPhone").unwrap();
    assert_eq!(
        EntityProfile::effective_ttl_seconds(phone),
        DEFAULT_GATED_TTL_SECONDS
    );

    let too_low = r#"{
        "schema": "agent-foundry.entity-profile.v1",
        "entityId": "ttl-low",
        "kind": "person",
        "displayName": "TTL Low",
        "fields": { "email": { "tier": "gated_pii", "value": "a@b.example", "ttlSeconds": 59 } }
    }"#;
    assert!(EntityProfile::from_json_str_strict(too_low).is_err());

    let too_high = r#"{
        "schema": "agent-foundry.entity-profile.v1",
        "entityId": "ttl-high",
        "kind": "person",
        "displayName": "TTL High",
        "fields": { "email": { "tier": "gated_pii", "value": "a@b.example", "ttlSeconds": 86401 } }
    }"#;
    assert!(EntityProfile::from_json_str_strict(too_high).is_err());
}

#[test]
fn file_store_loads_profiles_and_rejects_symlinks() {
    let dir = temp_dir("file-store");
    let org_path = dir.join("org.json");
    fs::write(&org_path, sample_org_json()).unwrap();

    let store = FileProfileStore::open(&dir).unwrap();
    let list = store.list(None).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].entity_id, "acme-widgets");

    let link_path = dir.join("link.json");
    symlink(&org_path, &link_path).unwrap();
    let err = store.list(None).unwrap_err();
    assert!(matches!(err, BrokerError::UnsafePath(_)));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn broker_engine_enforces_tier_access_grants_and_revocation() {
    let org = EntityProfile::from_json_str_strict(sample_org_json()).unwrap();
    let person = EntityProfile::from_json_str_strict(sample_person_json()).unwrap();
    let store = Arc::new(InMemoryProfileStore::from_profiles(vec![org, person]).unwrap());

    // Fail-closed default hook denies Tier 2.
    let engine_closed =
        BrokerEngine::with_hooks(store.clone(), Arc::new(DenyAllApprovalHook), None);
    let denied = engine_closed
        .request_fields(
            "thread-1",
            "acme-widgets",
            &["billingEmail".into()],
            "invoice check",
            Some(300),
        )
        .unwrap();
    assert!(!denied.approved);

    // Pre-authorized hook approves Tier 2 scoped to thread-1 only.
    let hook = Arc::new(InMemoryGrantHook::new());
    hook.allow("acme-widgets", "billingEmail");
    let engine = BrokerEngine::with_hooks(store, hook, None);

    let who = engine.whoami().unwrap();
    assert_eq!(who.organization.unwrap().entity_id, "acme-widgets");
    assert_eq!(who.person.unwrap().entity_id, "alice-operator");

    let orgs = engine
        .list_entities(Some(EntityKind::Organization))
        .unwrap();
    assert_eq!(orgs.len(), 1);

    // Before grant: Tier 2 is redacted, Tier 3 never has plaintext.
    let view_before = engine
        .get_entity(Some("thread-1"), "acme-widgets", None)
        .unwrap();
    assert_eq!(
        view_before.fields["domain"].value.as_ref().unwrap(),
        "acme.example"
    );
    assert!(view_before.fields["billingEmail"].redacted);
    assert!(view_before.fields["billingEmail"].value.is_none());
    assert_eq!(view_before.fields["apiToken"].tier, FieldTier::SecretRef);
    assert!(view_before.fields["apiToken"].value.is_none());
    assert_eq!(
        view_before.fields["apiToken"].secret_ref.as_deref(),
        Some("vault://acme/prod/api-token")
    );

    // Requesting Tier 3 returns DENY_NEVER_PRINT.
    let err = engine
        .request_fields(
            "thread-1",
            "acme-widgets",
            &["apiToken".into()],
            "need key",
            None,
        )
        .unwrap_err();
    assert_eq!(err.code(), "DENY_NEVER_PRINT");

    // Approve Tier 2 for thread-1.
    let res = engine
        .request_fields(
            "thread-1",
            "acme-widgets",
            &["billingEmail".into()],
            "invoice check",
            Some(600),
        )
        .unwrap();
    assert!(res.approved);
    assert_eq!(res.ttl_seconds, 300); // capped by field ttlSeconds

    // thread-1 sees Tier 2, thread-2 does NOT.
    let view_t1 = engine
        .get_entity(Some("thread-1"), "acme-widgets", None)
        .unwrap();
    assert!(!view_t1.fields["billingEmail"].redacted);
    assert_eq!(
        view_t1.fields["billingEmail"].value.as_ref().unwrap(),
        "billing@acme.example"
    );
    let view_t2 = engine
        .get_entity(Some("thread-2"), "acme-widgets", None)
        .unwrap();
    assert!(view_t2.fields["billingEmail"].redacted);

    // Immediate revocation clears thread-1 grants.
    let removed = engine.revoke("thread-1").unwrap();
    assert_eq!(removed, 1);
    let view_after = engine
        .get_entity(Some("thread-1"), "acme-widgets", None)
        .unwrap();
    assert!(view_after.fields["billingEmail"].redacted);
}

struct MockHandoff;

impl SecretHandoffHook for MockHandoff {
    fn handoff(
        &self,
        _thread_id: &str,
        _entity_id: &str,
        _field: &str,
        secret_ref: &str,
    ) -> Result<SecretHandoffReceipt, BrokerError> {
        assert!(secret_ref.starts_with("vault://"));
        Ok(SecretHandoffReceipt {
            handoff_id: "hoff-1".into(),
            authority: "mock-vault".into(),
        })
    }
}

#[test]
fn secret_handoff_returns_opaque_receipt_without_plaintext() {
    let org = EntityProfile::from_json_str_strict(sample_org_json()).unwrap();
    let store = Arc::new(InMemoryProfileStore::from_profiles(vec![org]).unwrap());
    let engine = BrokerEngine::with_hooks(
        store,
        Arc::new(DenyAllApprovalHook),
        Some(Arc::new(MockHandoff)),
    );
    let receipt = engine
        .handoff_secret("thread-1", "acme-widgets", "apiToken")
        .unwrap();
    assert_eq!(receipt.handoff_id, "hoff-1");
    assert_eq!(receipt.authority, "mock-vault");
}

#[test]
fn startup_renderer_emits_only_tier1_and_respects_byte_budget() {
    let org = EntityProfile::from_json_str_strict(sample_org_json()).unwrap();
    let person = EntityProfile::from_json_str_strict(sample_person_json()).unwrap();
    let profiles = vec![org, person];

    let md = render_startup_context(&profiles, RenderFormat::Markdown, 2048).unwrap();
    assert!(md.contains("acme.example"));
    assert!(md.contains("Engineering Lead"));
    assert!(!md.contains("billing@acme.example"));
    assert!(!md.contains("+1-555-0100"));
    assert!(!md.contains("vault://acme/prod/api-token"));
    assert!(md.len() <= 2048);

    let json = render_startup_context(&profiles, RenderFormat::Json, 2048).unwrap();
    assert!(json.contains("acme.example"));
    assert!(!json.contains("billing@acme.example"));
    assert!(!json.contains("vault://acme/prod/api-token"));
    assert!(json.len() <= 2048);

    let tiny = render_startup_context(&profiles, RenderFormat::Markdown, 120).unwrap();
    assert!(tiny.len() <= 120);
}
