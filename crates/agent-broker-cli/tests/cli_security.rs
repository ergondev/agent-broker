use std::fs;
use std::process::Command;

#[test]
fn cli_validate_does_not_leak_wrong_typed_tier_values() {
    let tmp = std::env::temp_dir().join(format!("agent-broker-cli-h1-{}.json", std::process::id()));
    let payload = r#"{
        "schemaVersion": "agent-foundry.entity-profile.v1",
        "entityId": "cli-leak",
        "kind": "person",
        "displayName": "CLI Leak",
        "fields": {
            "email": { "tier": "gated_pii", "value": "private.person@example.invalid", "ttlSeconds": "sk-live-cli-leak" }
        }
    }"#;
    fs::write(&tmp, payload).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_agent-broker"))
        .args(["validate", tmp.to_str().unwrap()])
        .output()
        .expect("run agent-broker binary");
    let _ = fs::remove_file(&tmp);

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("private.person@example.invalid"));
    assert!(!stderr.contains("sk-live-cli-leak"));
}
