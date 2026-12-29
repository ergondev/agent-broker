//! Stdio MCP server entrypoint for `agent-broker-mcp`.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use agent_broker_core::{
    BrokerEngine, BrokerError, FileProfileStore, redact_error_message, validate_identifier,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let msg = redact_error_message(&err.to_string());
            eprintln!("agent-broker-mcp error [{}]: {msg}", err.code());
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), BrokerError> {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut store_dir = env::var_os("AGENT_BROKER_STORE_DIR").map(PathBuf::from);
    // Fail closed on non-UTF-8 AGENT_BROKER_THREAD_ID rather than silently running unpinned (N2).
    let mut bound_thread_id = match env::var("AGENT_BROKER_THREAD_ID") {
        Ok(val) => Some(val),
        Err(env::VarError::NotPresent) => None,
        Err(env::VarError::NotUnicode(_)) => {
            return Err(BrokerError::InvalidArgument(
                "AGENT_BROKER_THREAD_ID must be valid UTF-8".into(),
            ));
        }
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| {
                    BrokerError::InvalidArgument("--store requires a path".into())
                })?;
                store_dir = Some(PathBuf::from(val));
            }
            "--thread-id" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| {
                    BrokerError::InvalidArgument("--thread-id requires an identifier".into())
                })?;
                bound_thread_id = Some(val.clone());
            }
            _ => {
                return Err(BrokerError::InvalidArgument("unknown argument".into()));
            }
        }
        i += 1;
    }

    if let Some(ref tid) = bound_thread_id {
        validate_identifier("thread_id", tid)?;
    }

    let dir = store_dir.ok_or_else(|| {
        BrokerError::InvalidArgument(
            "missing store directory (use --store or AGENT_BROKER_STORE_DIR)".into(),
        )
    })?;
    let store = FileProfileStore::open(dir)?;
    // Fail-closed default: DenyAllApprovalHook.
    let engine = BrokerEngine::new(Arc::new(store));
    agent_broker_mcp::run_stdio_with_thread(&engine, bound_thread_id.as_deref())
        .map_err(|_| BrokerError::Io("stdio server error".into()))
}
