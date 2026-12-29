use std::sync::Arc;

use agent_broker_core::{BrokerEngine, EntityProfile, InMemoryProfileStore};
use agent_broker_mcp::handle_raw_request;
use serde_json::json;

fn test_engine() -> BrokerEngine {
    let org = EntityProfile::from_json_str_strict(
        r#"{
            "schema": "agent-foundry.entity-profile.v1",
            "entityId": "acme-widgets",
            "kind": "organization",
            "displayName": "Acme Widgets",
            "isSelf": true,
            "fields": {
                "domain": { "tier": "public", "value": "acme.example" },
                "billingEmail": { "tier": "gated_pii", "value": "billing@acme.example" },
                "apiToken": { "tier": "secret_ref", "secretRef": "vault://acme/api-token" }
            }
        }"#,
    )
    .unwrap();
    let store = Arc::new(InMemoryProfileStore::from_profiles(vec![org]).unwrap());
    BrokerEngine::new(store)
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
fn enforces_fail_closed_and_deny_never_print() {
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
