use std::sync::Arc;

use agent_broker_core::{BrokerEngine, EntityProfile, InMemoryProfileStore};
use agent_broker_mcp::{MAX_FRAME_BYTES, handle_raw_request, handle_raw_request_with_thread};
use serde_json::json;

fn test_engine() -> BrokerEngine {
    let org = EntityProfile::from_json_str_strict(
        r#"{
            "schemaVersion": "agent-foundry.entity-profile.v1",
            "entityId": "acme-widgets",
            "kind": "organization",
            "displayName": "Acme Widgets",
            "fields": {
                "domain": { "tier": "public", "value": "acme.example" },
                "billingEmail": { "tier": "gated_pii", "value": "billing@acme.example", "ttlSeconds": 900 },
                "apiToken": { "tier": "secret_ref", "secretRef": "vault://acme/api-token" }
            }
        }"#,
    )
    .unwrap();
    let store = Arc::new(InMemoryProfileStore::from_profiles(vec![org]).unwrap());
    BrokerEngine::new(store).with_self_ids(Some("acme-widgets".into()), None)
}

#[test]
fn initializes_and_lists_all_four_tools() {
    let engine = test_engine();
    let init = handle_raw_request(
        &engine,
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
    )
    .unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "agent-broker-mcp");

    let list = handle_raw_request(
        &engine,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}).to_string(),
    )
    .unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 4);
}

#[test]
fn enforces_fail_closed_h2_redaction_and_deny_never_print() {
    let engine = test_engine();

    let get = handle_raw_request(
        &engine,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "context_entity_get",
                "arguments": { "entity_id": "acme-widgets", "thread_id": "t-1" }
            }
        })
        .to_string(),
    )
    .unwrap();
    let sc = &get["result"]["structuredContent"];
    assert_eq!(sc["fields"]["domain"]["value"], "acme.example");
    assert_eq!(sc["fields"]["billingEmail"]["redacted"], true);
    assert!(sc["fields"]["billingEmail"].get("value").is_none());
    assert_eq!(sc["fields"]["apiToken"]["present"], true);
    assert_eq!(sc["fields"]["apiToken"]["redacted"], true);
    assert!(!get.to_string().contains("vault://acme/api-token"));

    let denied = handle_raw_request(
        &engine,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "context_request_fields",
                "arguments": {
                    "thread_id": "t-1",
                    "entity_id": "acme-widgets",
                    "fields": ["billingEmail"],
                    "reason": "test"
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(denied["result"]["structuredContent"]["approved"], false);

    let secret_err = handle_raw_request(
        &engine,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "context_request_fields",
                "arguments": {
                    "thread_id": "t-1",
                    "entity_id": "acme-widgets",
                    "fields": ["apiToken"],
                    "reason": "should fail"
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(secret_err["result"]["isError"], true);
    assert!(
        secret_err["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("DENY_NEVER_PRINT")
    );
}

#[test]
fn m4_rejects_mismatched_bound_thread_id_and_l1_strict_types() {
    let engine = test_engine();

    let mismatch = handle_raw_request_with_thread(
        &engine,
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "context_entity_get",
                "arguments": { "entity_id": "acme-widgets", "thread_id": "other-thread" }
            }
        })
        .to_string(),
        Some("pinned-thread"),
    )
    .unwrap();
    assert_eq!(mismatch["result"]["isError"], true);
    assert!(
        mismatch["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("INVALID_ARGUMENT")
    );

    let bad_ttl = handle_raw_request(
        &engine,
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "context_request_fields",
                "arguments": {
                    "thread_id": "t-1",
                    "entity_id": "acme-widgets",
                    "fields": ["billingEmail"],
                    "ttl_seconds": "not-a-number"
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(bad_ttl["result"]["isError"], true);

    let bad_fields = handle_raw_request(
        &engine,
        &json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "context_request_fields",
                "arguments": {
                    "thread_id": "t-1",
                    "entity_id": "acme-widgets",
                    "fields": ["billingEmail", 42]
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(bad_fields["result"]["isError"], true);

    let bad_parse = handle_raw_request(&engine, r#"{"bad": "sk-live-secret-parse" "#).unwrap();
    assert_eq!(bad_parse["error"]["code"], -32700);
    assert!(!bad_parse.to_string().contains("sk-live-secret-parse"));

    let huge = "x".repeat(MAX_FRAME_BYTES + 1);
    let too_big = handle_raw_request(&engine, &huge).unwrap();
    assert_eq!(too_big["error"]["code"], -32600);
}
