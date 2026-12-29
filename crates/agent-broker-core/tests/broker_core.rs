use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use agent_broker_core::{
    ApprovalDecision, ApprovalHook, ApprovalRequest, BrokerEngine, BrokerError,
    DEFAULT_GATED_TTL_SECONDS, DenyAllApprovalHook, EntityKind, EntityProfile, FieldTier,
    FileProfileStore, InMemoryGrantHook, InMemoryProfileStore, ProfileStore, RenderFormat,
    SecretHandoffHook, SecretHandoffReceipt, render_startup_context,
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
fn rejects_duplicate_json_keys_including_nested_without_echoing_keys() {
    let raw = r#"{
        "schema": "agent-foundry.entity-profile.v1",
        "entityId": "dup",
        "kind": "brand",
        "displayName": "Dup Brand",
        "fields": {
            "secretish": {
                "tier": "public",
                "value": { "sk-secret-key": 1, "sk-secret-key": 2 }
            }
        }
    }"#;
    let err = EntityProfile::from_json_str_strict(raw).unwrap_err();
    assert!(matches!(err, BrokerError::DuplicateKey(_)));
    assert!(!err.to_string().contains("sk-secret-key"));
}

#[test]
fn h1_validation_errors_never_leak_offending_values_or_schema() {
    let wrong_tier_val = r#"{
        "schema": "agent-foundry.entity-profile.v1",
        "entityId": "leak-check",
        "kind": "person",
        "displayName": "Leak Check",
        "fields": {
            "email": { "tier": "gated_pii", "value": "jane.doe@private.example", "ttlSeconds": "sk-live-SECRET123" }
        }
    }"#;
    let err = EntityProfile::from_json_str_strict(wrong_tier_val).unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains("jane.doe@private.example"));
    assert!(!msg.contains("sk-live-SECRET123"));

    let bad_schema = r#"{
        "schema": "sk-live-schema-secret",
        "entityId": "bad-schema",
        "kind": "organization",
        "displayName": "Bad Schema",
        "fields": {}
    }"#;
    let err2 = EntityProfile::from_json_str_strict(bad_schema).unwrap_err();
    assert!(!err2.to_string().contains("sk-live-schema-secret"));
}

#[test]
fn h2_rejects_disallowed_secret_ref_schemes_and_credential_uris() {
    for bad_ref in [
        "https://user:pass@api.example/v1",
        "postgres://admin:pw@db.example/prod",
        "redis://default:pw@cache.example:6379",
        "vault://acme/token?api_key=secret",
        "vault://acme/token#fragment",
        "vault://user@acme/token",
        "vault://acme/bad\\path",
    ] {
        let raw = format!(
            r#"{{
                "schema": "agent-foundry.entity-profile.v1",
                "entityId": "bad-ref",
                "kind": "workspace",
                "displayName": "Bad Ref",
                "fields": {{
                    "tok": {{ "tier": "secret_ref", "secretRef": "{bad_ref}" }}
                }}
            }}"#
        );
        assert!(
            EntityProfile::from_json_str_strict(&raw).is_err(),
            "expected rejection for secretRef `{bad_ref}`"
        );
    }
}

#[test]
fn rejects_control_chars_bidi_and_non_ascii_identifiers() {
    for bad_id in [
        "bad\nid",
        "bad id",
        "bad\u{202E}id",
        "băd-id",
        "bad\u{200B}id",
    ] {
        let raw = serde_json::json!({
            "schema": "agent-foundry.entity-profile.v1",
            "entityId": bad_id,
            "kind": "customer",
            "displayName": "Bad",
            "fields": {}
        })
        .to_string();
        assert!(
            EntityProfile::from_json_str_strict(&raw).is_err(),
            "expected rejection for entityId"
        );
    }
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
fn file_store_loads_profiles_and_rejects_symlinks_without_leaking_paths() {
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
    assert!(!err.to_string().contains(&dir.display().to_string()));

    // Trailing slash on symlink root must still be rejected.
    let root_link = temp_dir("root-link-parent").join("symdir");
    symlink(&dir, &root_link).unwrap();
    let with_slash = format!("{}/", root_link.display());
    let err_root = FileProfileStore::open(&with_slash).unwrap_err();
    assert!(matches!(err_root, BrokerError::UnsafePath(_)));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn broker_engine_enforces_tier_access_grants_and_revocation() {
    let org = EntityProfile::from_json_str_strict(sample_org_json()).unwrap();
    let person = EntityProfile::from_json_str_strict(sample_person_json()).unwrap();
    let store = Arc::new(InMemoryProfileStore::from_profiles(vec![org, person]).unwrap());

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
    assert!(denied.approval_id.starts_with("broker_req_"));
    assert_eq!(denied.approval_id.len(), "broker_req_".len() + 32);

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

    // Before grant: Tier 2 is redacted, Tier 3 returns present:true, redacted:true (no raw URI).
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
    assert_eq!(view_before.fields["apiToken"].present, Some(true));
    assert!(view_before.fields["apiToken"].redacted);
    let serialized = serde_json::to_string(&view_before).unwrap();
    assert!(!serialized.contains("vault://acme/prod/api-token"));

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
    assert_eq!(res.ttl_seconds, 300);

    // Unrelated thread-2 does not see thread-1's grant.
    let view_t2 = engine
        .get_entity(Some("thread-2"), "acme-widgets", None)
        .unwrap();
    assert!(view_t2.fields["billingEmail"].redacted);

    let removed = engine.revoke("thread-1").unwrap();
    assert_eq!(removed, 1);
    let view_after = engine
        .get_entity(Some("thread-1"), "acme-widgets", None)
        .unwrap();
    assert!(view_after.fields["billingEmail"].redacted);
}

struct OverbroadApprovalHook;

impl ApprovalHook for OverbroadApprovalHook {
    fn request_approval(&self, _req: &ApprovalRequest) -> Result<ApprovalDecision, BrokerError> {
        Ok(ApprovalDecision::Approved {
            fields: vec!["billingEmail".into(), "unrequestedSecretPii".into()],
            ttl_seconds: 86_400,
        })
    }
}

#[test]
fn m1_drops_unrequested_approved_fields_and_caps_ttl() {
    let profile = EntityProfile::from_json_str_strict(
        r#"{
            "schema": "agent-foundry.entity-profile.v1",
            "entityId": "acme-m1",
            "kind": "organization",
            "displayName": "Acme M1",
            "fields": {
                "billingEmail": { "tier": "gated_pii", "value": "billing@acme.example", "ttlSeconds": 120 },
                "unrequestedSecretPii": { "tier": "gated_pii", "value": "do-not-grant@acme.example" }
            }
        }"#,
    )
    .unwrap();
    let store = Arc::new(InMemoryProfileStore::from_profiles(vec![profile]).unwrap());
    let engine = BrokerEngine::with_hooks(store, Arc::new(OverbroadApprovalHook), None);

    let res = engine
        .request_fields(
            "t-m1",
            "acme-m1",
            &["billingEmail".into()],
            "check billing",
            Some(900),
        )
        .unwrap();
    assert!(res.approved);
    assert_eq!(res.granted_fields, vec!["billingEmail".to_owned()]);
    assert_eq!(res.ttl_seconds, 120);

    let view = engine.get_entity(Some("t-m1"), "acme-m1", None).unwrap();
    assert!(!view.fields["billingEmail"].redacted);
    assert!(view.fields["unrequestedSecretPii"].redacted);
}

struct RevokeDuringApprovalHook {
    engine_slot: std::sync::Mutex<Option<Arc<BrokerEngine>>>,
}

impl ApprovalHook for RevokeDuringApprovalHook {
    fn request_approval(&self, req: &ApprovalRequest) -> Result<ApprovalDecision, BrokerError> {
        if let Some(engine) = self.engine_slot.lock().unwrap().as_ref() {
            let _ = engine.revoke(&req.subject.thread);
        }
        Ok(ApprovalDecision::Approved {
            fields: req.target.fields.clone(),
            ttl_seconds: 300,
        })
    }
}

#[test]
fn m2_discards_grant_when_thread_revoked_during_pending_approval() {
    let org = EntityProfile::from_json_str_strict(sample_org_json()).unwrap();
    let store = Arc::new(InMemoryProfileStore::from_profiles(vec![org]).unwrap());
    let hook = Arc::new(RevokeDuringApprovalHook {
        engine_slot: std::sync::Mutex::new(None),
    });
    let engine = Arc::new(BrokerEngine::with_hooks(store, hook.clone(), None));
    *hook.engine_slot.lock().unwrap() = Some(engine.clone());

    let res = engine
        .request_fields(
            "t-race",
            "acme-widgets",
            &["billingEmail".into()],
            "race test",
            Some(300),
        )
        .unwrap();
    assert!(!res.approved);
    assert!(res.granted_fields.is_empty());

    let view = engine
        .get_entity(Some("t-race"), "acme-widgets", None)
        .unwrap();
    assert!(view.fields["billingEmail"].redacted);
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
fn l4_l5_debug_redaction_whoami_is_self_and_markdown_escaping() {
    let org = EntityProfile::from_json_str_strict(
        r#"{
            "schema": "agent-foundry.entity-profile.v1",
            "entityId": "escape-org",
            "kind": "organization",
            "displayName": "Acme `Inject` <!--comment-->",
            "isSelf": true,
            "fields": {
                "note": { "tier": "public", "value": "line1\u2028line2\u2029`code` <!--x-->" },
                "privateEmail": { "tier": "gated_pii", "value": "super-private@example.invalid" }
            }
        }"#,
    )
    .unwrap();
    let dbg = format!("{:?}", org.fields["privateEmail"]);
    assert!(!dbg.contains("super-private@example.invalid"));
    assert!(dbg.contains("[REDACTED]"));

    let non_self_person = EntityProfile::from_json_str_strict(
        r#"{
            "schema": "agent-foundry.entity-profile.v1",
            "entityId": "customer-contact",
            "kind": "person",
            "displayName": "Random Contact",
            "isSelf": false,
            "fields": { "role": { "tier": "public", "value": "Buyer" } }
        }"#,
    )
    .unwrap();
    let store =
        Arc::new(InMemoryProfileStore::from_profiles(vec![org.clone(), non_self_person]).unwrap());
    let engine = BrokerEngine::new(store);
    let who = engine.whoami().unwrap();
    assert!(who.person.is_none());

    let md = render_startup_context(&[org], RenderFormat::Markdown, 2048).unwrap();
    assert!(!md.contains('\u{2028}'));
    assert!(!md.contains('\u{2029}'));
    assert!(!md.contains("<!--comment-->"));
    assert!(!md.contains("`Inject`"));
    assert!(!md.contains("super-private@example.invalid"));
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
