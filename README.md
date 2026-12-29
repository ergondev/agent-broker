# agent-broker

Host-agnostic Rust workspace providing tiered entity context brokering, strict `agent-foundry.entity-profile.v1` validation, thread-scoped TTL grant caching, bounded startup context projection, a CLI, and a stdio JSON-RPC 2.0 MCP server.

## Data classification tiers

- **`public` (Tier 1):** Non-secret facts. Auto-readable, cached, and included in bounded startup projections.
- **`gated_pii` (Tier 2):** Permission-gated PII with bounded `ttlSeconds` (`60..=86400`, default `900`). Redacted unless an active thread-scoped grant exists.
- **`secret_ref` (Tier 3):** Opaque `secretRef` URI only. Plaintext values are rejected at validation time and never returned to agent context (`DENY_NEVER_PRINT`).

## Workspace crates

- `crates/agent-broker-core` — Entity Profile v1 model and strict duplicate-key validator, pluggable traits (`ProfileStore`, `ApprovalHook`, `SecretHandoffHook`), `BrokerEngine`, and `render_startup_context`.
- `crates/agent-broker-cli` (`agent-broker`) — CLI supporting `whoami`, `entity list [--kind ...]`, `entity get <entity-id> [--thread ...]`, `render [--format markdown|json] [--max-bytes 2048]`, and `validate <path>`.
- `crates/agent-broker-mcp` (`agent-broker-mcp`) — Zero-bloat stdio JSON-RPC 2.0 MCP server exposing `context_whoami`, `context_entity_list`, `context_entity_get`, and `context_request_fields`. Uses fail-closed `DenyAllApprovalHook` by default and bounds input frames to 2 MiB.

## Quick start

```bash
# Validate the included Acme Widgets example profiles
cargo run -p agent-broker-cli -- validate examples/

# Show Tier 1 organization and operator summary
cargo run -p agent-broker-cli -- --store examples whoami

# Render bounded Tier 1 startup context
cargo run -p agent-broker-cli -- --store examples render --format markdown --max-bytes 2048

# Inspect an entity (Tier 2 is redacted without a grant; Tier 3 shows opaque secretRef only)
cargo run -p agent-broker-cli -- --store examples --json entity get acme-widgets

# Start the stdio MCP server
AGENT_BROKER_STORE_DIR=examples cargo run -p agent-broker-mcp
```

## License

MIT — see [LICENSE](LICENSE).
