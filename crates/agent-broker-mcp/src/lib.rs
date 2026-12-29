//! Zero-bloat stdio JSON-RPC 2.0 MCP server library for `agent-broker`.

use std::io::{self, BufRead, Write};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use agent_broker_core::{BrokerEngine, EntityKind, redact_error_message};

/// Maximum allowed size of a single JSON-RPC input line/frame (2 MiB).
pub const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// Protocol version advertised during MCP `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

/// Run the stdio JSON-RPC 2.0 loop until EOF.
pub fn run_stdio(engine: &BrokerEngine) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut buf = Vec::new();

    loop {
        buf.clear();
        let n = read_bounded_line(&mut reader, &mut buf, MAX_FRAME_BYTES)?;
        if n == 0 {
            break;
        }
        let line = match std::str::from_utf8(&buf) {
            Ok(s) => s.trim(),
            Err(_) => {
                write_response(
                    &mut writer,
                    &JsonRpcResponse {
                        jsonrpc: "2.0",
                        id: Value::Null,
                        result: None,
                        error: Some(JsonRpcError {
                            code: -32700,
                            message: "invalid UTF-8 in JSON-RPC frame".into(),
                        }),
                    },
                )?;
                continue;
            }
        };
        if line.is_empty() {
            continue;
        }
        if let Some(resp) = handle_raw_request(engine, line) {
            write_response(&mut writer, &resp)?;
        }
    }
    Ok(())
}

/// Process a single raw JSON-RPC 2.0 line and return an optional response (None for notifications).
pub fn handle_raw_request(engine: &BrokerEngine, line: &str) -> Option<Value> {
    if line.len() > MAX_FRAME_BYTES {
        return Some(
            serde_json::to_value(JsonRpcResponse {
                jsonrpc: "2.0",
                id: Value::Null,
                result: None,
                error: Some(JsonRpcError {
                    code: -32600,
                    message: "JSON-RPC frame exceeds 2 MiB limit".into(),
                }),
            })
            .unwrap(),
        );
    }

    let req: JsonRpcRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(err) => {
            return Some(
                serde_json::to_value(JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(JsonRpcError {
                        code: -32700,
                        message: redact_error_message(&format!("parse error: {err}")),
                    }),
                })
                .unwrap(),
            );
        }
    };

    if req.jsonrpc != "2.0" {
        return req.id.map(|id| {
            serde_json::to_value(JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: None,
                error: Some(JsonRpcError {
                    code: -32600,
                    message: "unsupported jsonrpc version".into(),
                }),
            })
            .unwrap()
        });
    }

    // Notifications carry no id and expect no reply.
    let id = req.id?;
    let resp = match req.method.as_str() {
        "initialize" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "agent-broker-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            })),
            error: None,
        },
        "ping" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({})),
            error: None,
        },
        "tools/list" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({ "tools": tool_definitions() })),
            error: None,
        },
        "tools/call" => handle_tool_call(engine, id, &req.params),
        other => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32601,
                message: format!("method not found: {other}"),
            }),
        },
    };
    Some(serde_json::to_value(resp).unwrap())
}

fn handle_tool_call(engine: &BrokerEngine, id: Value, params: &Value) -> JsonRpcResponse {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32602,
                message: "missing tool `name`".into(),
            }),
        };
    };
    let args = params.get("arguments").unwrap_or(&Value::Null);

    let outcome = match name {
        "context_whoami" => engine.whoami().and_then(|v| {
            serde_json::to_value(v)
                .map_err(|e| agent_broker_core::BrokerError::Validation(e.to_string()))
        }),
        "context_entity_list" => {
            let kind = match args.get("kind").and_then(Value::as_str) {
                Some(raw) => match EntityKind::parse(raw) {
                    Ok(k) => Some(k),
                    Err(e) => {
                        return tool_error_response(id, e.code(), &e.to_string());
                    }
                },
                None => None,
            };
            engine.list_entities(kind).and_then(|v| {
                serde_json::to_value(v)
                    .map_err(|e| agent_broker_core::BrokerError::Validation(e.to_string()))
            })
        }
        "context_entity_get" => {
            let Some(entity_id) = args.get("entity_id").and_then(Value::as_str) else {
                return tool_error_response(id, "INVALID_ARGUMENT", "missing required `entity_id`");
            };
            let thread_id = args.get("thread_id").and_then(Value::as_str);
            let include_fields: Option<Vec<String>> = args
                .get("include_fields")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                });
            engine
                .get_entity(thread_id, entity_id, include_fields.as_deref())
                .and_then(|v| {
                    serde_json::to_value(v)
                        .map_err(|e| agent_broker_core::BrokerError::Validation(e.to_string()))
                })
        }
        "context_request_fields" => {
            let Some(thread_id) = args.get("thread_id").and_then(Value::as_str) else {
                return tool_error_response(id, "INVALID_ARGUMENT", "missing required `thread_id`");
            };
            let Some(entity_id) = args.get("entity_id").and_then(Value::as_str) else {
                return tool_error_response(id, "INVALID_ARGUMENT", "missing required `entity_id`");
            };
            let fields: Vec<String> = args
                .get("fields")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let reason = args.get("reason").and_then(Value::as_str).unwrap_or("");
            let ttl_seconds = args.get("ttl_seconds").and_then(Value::as_u64);
            engine
                .request_fields(thread_id, entity_id, &fields, reason, ttl_seconds)
                .and_then(|v| {
                    serde_json::to_value(v)
                        .map_err(|e| agent_broker_core::BrokerError::Validation(e.to_string()))
                })
        }
        other => {
            return JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: None,
                error: Some(JsonRpcError {
                    code: -32601,
                    message: format!("unknown tool: {other}"),
                }),
            };
        }
    };

    match outcome {
        Ok(value) => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "content": [{
                    "type": "text",
                    "text": serde_json::to_string_pretty(&value).unwrap_or_default()
                }],
                "structuredContent": value,
                "isError": false
            })),
            error: None,
        },
        Err(err) => tool_error_response(id, err.code(), &err.to_string()),
    }
}

fn tool_error_response(id: Value, code: &str, message: &str) -> JsonRpcResponse {
    let redacted = redact_error_message(message);
    JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: Some(json!({
            "content": [{
                "type": "text",
                "text": format!("{code}: {redacted}")
            }],
            "isError": true
        })),
        error: None,
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "context_whoami",
            "description": "Return Tier 1 public summary for the local organization and person (self).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }
        },
        {
            "name": "context_entity_list",
            "description": "List entity IDs, kinds, display names, and aliases without Tier 2 or Tier 3 values.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "kind": {
                        "type": "string",
                        "enum": ["organization", "customer", "person", "brand", "workspace"]
                    }
                }
            }
        },
        {
            "name": "context_entity_get",
            "description": "Return Tier 1 values, thread-granted Tier 2 values, and opaque Tier 3 secretRef metadata only.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["entity_id"],
                "properties": {
                    "entity_id": { "type": "string" },
                    "thread_id": { "type": "string" },
                    "include_fields": {
                        "type": "array",
                        "items": { "type": "string" }
                    }
                }
            }
        },
        {
            "name": "context_request_fields",
            "description": "Request a temporary thread-scoped grant for Tier 2 gated_pii fields. Rejects Tier 3 secret_ref fields with DENY_NEVER_PRINT.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["thread_id", "entity_id", "fields"],
                "properties": {
                    "thread_id": { "type": "string" },
                    "entity_id": { "type": "string" },
                    "fields": {
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "reason": { "type": "string" },
                    "ttl_seconds": { "type": "integer", "minimum": 60, "maximum": 86400 }
                }
            }
        }
    ])
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<usize> {
    let mut total = 0;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(total);
        }
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let take = match newline_pos {
            Some(pos) => pos + 1,
            None => available.len(),
        };
        if total + take > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "JSON-RPC input frame exceeds 2 MiB limit",
            ));
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        total += take;
        if newline_pos.is_some() {
            return Ok(total);
        }
    }
}

fn write_response<W: Write>(writer: &mut W, value: &impl Serialize) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, value)?;
    writer.write_all(b"\n")?;
    writer.flush()
}
