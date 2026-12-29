//! Zero-bloat stdio JSON-RPC 2.0 MCP server library for `agent-broker`.

use std::io::{self, BufRead, Write};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use agent_broker_core::{
    BrokerEngine, BrokerError, EntityKind, redact_error_message, validate_identifier,
};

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

/// Run the stdio JSON-RPC 2.0 loop until EOF without a pinned thread ID.
pub fn run_stdio(engine: &BrokerEngine) -> io::Result<()> {
    run_stdio_with_thread(engine, None)
}

/// Run the stdio JSON-RPC 2.0 loop until EOF with an optional pinned `bound_thread_id`.
///
/// When `bound_thread_id` is `Some`, every caller-supplied `thread_id` must match it
/// (mismatches are rejected with `INVALID_ARGUMENT`), and omitted `thread_id` arguments
/// default to the bound thread ID.
pub fn run_stdio_with_thread(
    engine: &BrokerEngine,
    bound_thread_id: Option<&str>,
) -> io::Result<()> {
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
        if let Some(resp) = handle_raw_request_with_thread(engine, line, bound_thread_id) {
            write_response(&mut writer, &resp)?;
        }
    }
    Ok(())
}

/// Process a single raw JSON-RPC 2.0 line without a pinned thread ID.
pub fn handle_raw_request(engine: &BrokerEngine, line: &str) -> Option<Value> {
    handle_raw_request_with_thread(engine, line, None)
}

/// Process a single raw JSON-RPC 2.0 line with an optional pinned `bound_thread_id`.
pub fn handle_raw_request_with_thread(
    engine: &BrokerEngine,
    line: &str,
    bound_thread_id: Option<&str>,
) -> Option<Value> {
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
            // Never forward raw serde_json error messages (they can quote offending values).
            let line_no = err.line();
            let col_no = err.column();
            return Some(
                serde_json::to_value(JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(JsonRpcError {
                        code: -32700,
                        message: format!(
                            "invalid JSON-RPC request at line {line_no}, column {col_no}"
                        ),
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
        "tools/call" => handle_tool_call(engine, id, &req.params, bound_thread_id),
        _ => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32601,
                message: "method not found".into(),
            }),
        },
    };
    Some(serde_json::to_value(resp).unwrap())
}

fn handle_tool_call(
    engine: &BrokerEngine,
    id: Value,
    params: &Value,
    bound_thread_id: Option<&str>,
) -> JsonRpcResponse {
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
    let args = match params.get("arguments") {
        None | Some(Value::Null) => &Value::Null,
        Some(v @ Value::Object(_)) => v,
        Some(_) => {
            return tool_error_response(
                id,
                "INVALID_ARGUMENT",
                "`arguments` must be a JSON object",
            );
        }
    };

    let outcome = match name {
        "context_whoami" => engine.whoami().and_then(|v| {
            serde_json::to_value(v)
                .map_err(|_| BrokerError::Validation("failed to serialize response".into()))
        }),
        "context_entity_list" => {
            let kind = match parse_optional_string(args, "kind") {
                Ok(Some(raw)) => match EntityKind::parse(raw) {
                    Ok(k) => Some(k),
                    Err(e) => return tool_error_response(id, e.code(), &e.to_string()),
                },
                Ok(None) => None,
                Err(e) => return tool_error_response(id, e.code(), &e.to_string()),
            };
            engine.list_entities(kind).and_then(|v| {
                serde_json::to_value(v)
                    .map_err(|_| BrokerError::Validation("failed to serialize response".into()))
            })
        }
        "context_entity_get" => {
            let entity_id = match parse_required_string(args, "entity_id") {
                Ok(v) => v,
                Err(e) => return tool_error_response(id, e.code(), &e.to_string()),
            };
            let caller_thread_id = match parse_optional_string(args, "thread_id") {
                Ok(v) => v,
                Err(e) => return tool_error_response(id, e.code(), &e.to_string()),
            };
            let effective_thread = match resolve_thread_id(caller_thread_id, bound_thread_id, false)
            {
                Ok(t) => t,
                Err(e) => return tool_error_response(id, e.code(), &e.to_string()),
            };
            let include_fields = match parse_optional_string_array(args, "include_fields") {
                Ok(v) => v,
                Err(e) => return tool_error_response(id, e.code(), &e.to_string()),
            };
            engine
                .get_entity(effective_thread, entity_id, include_fields.as_deref())
                .and_then(|v| {
                    serde_json::to_value(v)
                        .map_err(|_| BrokerError::Validation("failed to serialize response".into()))
                })
        }
        "context_request_fields" => {
            let caller_thread_id = match parse_optional_string(args, "thread_id") {
                Ok(v) => v,
                Err(e) => return tool_error_response(id, e.code(), &e.to_string()),
            };
            let effective_thread = match resolve_thread_id(caller_thread_id, bound_thread_id, true)
            {
                Ok(Some(t)) => t,
                Ok(None) => {
                    return tool_error_response(
                        id,
                        "INVALID_ARGUMENT",
                        "missing required `thread_id`",
                    );
                }
                Err(e) => return tool_error_response(id, e.code(), &e.to_string()),
            };
            let entity_id = match parse_required_string(args, "entity_id") {
                Ok(v) => v,
                Err(e) => return tool_error_response(id, e.code(), &e.to_string()),
            };
            let fields = match parse_required_string_array(args, "fields") {
                Ok(v) => v,
                Err(e) => return tool_error_response(id, e.code(), &e.to_string()),
            };
            let reason = match parse_optional_string(args, "reason") {
                Ok(v) => v.unwrap_or(""),
                Err(e) => return tool_error_response(id, e.code(), &e.to_string()),
            };
            let ttl_seconds = match parse_optional_u64(args, "ttl_seconds") {
                Ok(v) => v,
                Err(e) => return tool_error_response(id, e.code(), &e.to_string()),
            };
            engine
                .request_fields(effective_thread, entity_id, &fields, reason, ttl_seconds)
                .and_then(|v| {
                    serde_json::to_value(v)
                        .map_err(|_| BrokerError::Validation("failed to serialize response".into()))
                })
        }
        _ => {
            return JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: None,
                error: Some(JsonRpcError {
                    code: -32601,
                    message: "unknown tool".into(),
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

fn resolve_thread_id<'a>(
    caller: Option<&'a str>,
    bound: Option<&'a str>,
    required: bool,
) -> Result<Option<&'a str>, BrokerError> {
    match (bound, caller) {
        (Some(b), Some(c)) if b != c => Err(BrokerError::InvalidArgument(
            "caller `thread_id` does not match server-bound thread ID".into(),
        )),
        (Some(b), _) => {
            validate_identifier("thread_id", b)?;
            Ok(Some(b))
        }
        (None, Some(c)) => {
            validate_identifier("thread_id", c)?;
            Ok(Some(c))
        }
        (None, None) if required => Err(BrokerError::InvalidArgument(
            "missing required `thread_id`".into(),
        )),
        (None, None) => Ok(None),
    }
}

fn parse_required_string<'a>(args: &'a Value, key: &str) -> Result<&'a str, BrokerError> {
    match args.get(key) {
        Some(Value::String(s)) => Ok(s.as_str()),
        Some(_) => Err(BrokerError::InvalidArgument(format!(
            "`{key}` must be a string"
        ))),
        None => Err(BrokerError::InvalidArgument(format!(
            "missing required `{key}`"
        ))),
    }
}

fn parse_optional_string<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, BrokerError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(BrokerError::InvalidArgument(format!(
            "`{key}` must be a string"
        ))),
    }
}

fn parse_optional_u64(args: &Value, key: &str) -> Result<Option<u64>, BrokerError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_u64().map(Some).ok_or_else(|| {
            BrokerError::InvalidArgument(format!("`{key}` must be an unsigned integer"))
        }),
        Some(_) => Err(BrokerError::InvalidArgument(format!(
            "`{key}` must be an unsigned integer"
        ))),
    }
}

fn parse_required_string_array(args: &Value, key: &str) -> Result<Vec<String>, BrokerError> {
    match args.get(key) {
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for elem in arr {
                let s = elem.as_str().ok_or_else(|| {
                    BrokerError::InvalidArgument(format!("`{key}` must be an array of strings"))
                })?;
                out.push(s.to_owned());
            }
            Ok(out)
        }
        Some(_) => Err(BrokerError::InvalidArgument(format!(
            "`{key}` must be an array of strings"
        ))),
        None => Err(BrokerError::InvalidArgument(format!(
            "missing required `{key}`"
        ))),
    }
}

fn parse_optional_string_array(
    args: &Value,
    key: &str,
) -> Result<Option<Vec<String>>, BrokerError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for elem in arr {
                let s = elem.as_str().ok_or_else(|| {
                    BrokerError::InvalidArgument(format!("`{key}` must be an array of strings"))
                })?;
                out.push(s.to_owned());
            }
            Ok(Some(out))
        }
        Some(_) => Err(BrokerError::InvalidArgument(format!(
            "`{key}` must be an array of strings"
        ))),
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
            "description": "Return Tier 1 public summary for the local organization and explicitly marked self person.",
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
            "description": "Return Tier 1 values, thread-granted Tier 2 values, and redacted presence metadata for Tier 3 secret_ref fields.",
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
                "required": ["entity_id", "fields"],
                "properties": {
                    "thread_id": { "type": "string" },
                    "entity_id": { "type": "string" },
                    "fields": {
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "reason": { "type": "string", "maxLength": 256 },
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
