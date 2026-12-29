//! CLI binary for querying, validating, and rendering `agent-broker` entity profiles.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use agent_broker_core::{
    BrokerEngine, BrokerError, DEFAULT_MAX_STARTUP_BYTES, EntityKind, FileProfileStore,
    ProfileStore, RenderFormat, redact_error_message, render_startup_context,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let msg = redact_error_message(&err.to_string());
            eprintln!("error [{}]: {msg}", err.code());
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), BrokerError> {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    if raw_args.is_empty() || raw_args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return Ok(());
    }

    let mut store_dir: Option<PathBuf> = env::var_os("AGENT_BROKER_STORE_DIR").map(PathBuf::from);
    let mut json_output = false;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;

    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "--store" => {
                i += 1;
                let val = raw_args.get(i).ok_or_else(|| {
                    BrokerError::InvalidArgument("--store requires a path".into())
                })?;
                store_dir = Some(PathBuf::from(val));
            }
            "--json" => {
                json_output = true;
            }
            other => {
                positional.push(other.to_owned());
            }
        }
        i += 1;
    }

    let cmd = positional
        .first()
        .map(String::as_str)
        .ok_or_else(|| BrokerError::InvalidArgument("missing subcommand".into()))?;

    match cmd {
        "validate" => {
            let target = positional
                .get(1)
                .ok_or_else(|| BrokerError::InvalidArgument("validate requires <path>".into()))?;
            let path = PathBuf::from(target);
            if path.is_dir() {
                let store = FileProfileStore::open(&path)?;
                let profiles = store.list(None)?;
                if json_output {
                    println!(
                        "{}",
                        serde_json::json!({ "valid": true, "count": profiles.len(), "path": target })
                    );
                } else {
                    println!("OK: validated {} profile(s) in {target}", profiles.len());
                }
            } else {
                let profile = FileProfileStore::load_file(&path)?;
                if json_output {
                    println!(
                        "{}",
                        serde_json::json!({ "valid": true, "entityId": profile.entity_id, "kind": profile.kind })
                    );
                } else {
                    println!(
                        "OK: validated entity `{}` ({})",
                        profile.entity_id, profile.kind
                    );
                }
            }
            Ok(())
        }
        "whoami" => {
            let engine = open_engine(store_dir)?;
            let who = engine.whoami()?;
            if json_output {
                println!("{}", serde_json::to_string_pretty(&who).unwrap());
            } else {
                if let Some(org) = who.organization {
                    println!("Organization: {} ({})", org.display_name, org.entity_id);
                    for (k, v) in org.fields {
                        if let Some(val) = v.value {
                            println!("  {k}: {val}");
                        }
                    }
                }
                if let Some(person) = who.person {
                    println!("Person: {} ({})", person.display_name, person.entity_id);
                    for (k, v) in person.fields {
                        if let Some(val) = v.value {
                            println!("  {k}: {val}");
                        }
                    }
                }
            }
            Ok(())
        }
        "entity" => {
            let sub = positional.get(1).map(String::as_str).ok_or_else(|| {
                BrokerError::InvalidArgument("entity requires `list` or `get`".into())
            })?;
            match sub {
                "list" => {
                    let mut kind_filter = None;
                    let mut j = 2;
                    while j < positional.len() {
                        if positional[j] == "--kind" {
                            j += 1;
                            let raw = positional.get(j).ok_or_else(|| {
                                BrokerError::InvalidArgument("--kind requires a value".into())
                            })?;
                            kind_filter = Some(EntityKind::parse(raw)?);
                        } else {
                            return Err(BrokerError::InvalidArgument(format!(
                                "unknown flag or argument `{}`",
                                positional[j]
                            )));
                        }
                        j += 1;
                    }
                    let engine = open_engine(store_dir)?;
                    let items = engine.list_entities(kind_filter)?;
                    if json_output {
                        println!("{}", serde_json::to_string_pretty(&items).unwrap());
                    } else {
                        for item in items {
                            println!("{} [{}] {}", item.entity_id, item.kind, item.display_name);
                        }
                    }
                    Ok(())
                }
                "get" => {
                    let entity_id = positional.get(2).ok_or_else(|| {
                        BrokerError::InvalidArgument("entity get requires <entity-id>".into())
                    })?;
                    let mut thread_id: Option<&str> = None;
                    let mut j = 3;
                    while j < positional.len() {
                        if positional[j] == "--thread" {
                            j += 1;
                            let raw = positional.get(j).ok_or_else(|| {
                                BrokerError::InvalidArgument("--thread requires a value".into())
                            })?;
                            thread_id = Some(raw.as_str());
                        } else {
                            return Err(BrokerError::InvalidArgument(format!(
                                "unknown flag or argument `{}`",
                                positional[j]
                            )));
                        }
                        j += 1;
                    }
                    let engine = open_engine(store_dir)?;
                    let view = engine.get_entity(thread_id, entity_id, None)?;
                    if json_output {
                        println!("{}", serde_json::to_string_pretty(&view).unwrap());
                    } else {
                        println!("{} [{}] {}", view.entity_id, view.kind, view.display_name);
                        for (k, field) in view.fields {
                            if field.redacted {
                                if field.present == Some(true) {
                                    println!("  {k} (secret_ref): [PRESENT, REDACTED]");
                                } else {
                                    println!("  {k} ({}): [REDACTED]", field.tier.as_str());
                                }
                            } else if let Some(val) = field.value {
                                println!("  {k} ({}): {val}", field.tier.as_str());
                            }
                        }
                    }
                    Ok(())
                }
                other => Err(BrokerError::InvalidArgument(format!(
                    "unknown entity subcommand `{other}`"
                ))),
            }
        }
        "render" => {
            let mut format = RenderFormat::Markdown;
            let mut max_bytes = DEFAULT_MAX_STARTUP_BYTES;
            let mut j = 1;
            while j < positional.len() {
                match positional[j].as_str() {
                    "--format" => {
                        j += 1;
                        let raw = positional.get(j).ok_or_else(|| {
                            BrokerError::InvalidArgument("--format requires a value".into())
                        })?;
                        format = RenderFormat::parse(raw)?;
                    }
                    "--max-bytes" => {
                        j += 1;
                        let raw = positional.get(j).ok_or_else(|| {
                            BrokerError::InvalidArgument("--max-bytes requires a value".into())
                        })?;
                        max_bytes = raw.parse::<usize>().map_err(|_| {
                            BrokerError::InvalidArgument("invalid --max-bytes integer".into())
                        })?;
                    }
                    other => {
                        return Err(BrokerError::InvalidArgument(format!(
                            "unknown render argument `{other}`"
                        )));
                    }
                }
                j += 1;
            }
            let engine = open_engine(store_dir)?;
            let profiles = engine.all_profiles()?;
            let rendered = render_startup_context(&profiles, format, max_bytes)?;
            print!("{rendered}");
            if !rendered.ends_with('\n') {
                println!();
            }
            Ok(())
        }
        other => Err(BrokerError::InvalidArgument(format!(
            "unknown subcommand `{other}`"
        ))),
    }
}

fn open_engine(store_dir: Option<PathBuf>) -> Result<BrokerEngine, BrokerError> {
    let dir = store_dir.ok_or_else(|| {
        BrokerError::InvalidArgument(
            "missing store directory (use --store or AGENT_BROKER_STORE_DIR)".into(),
        )
    })?;
    let store = FileProfileStore::open(dir)?;
    Ok(BrokerEngine::new(Arc::new(store)))
}

fn print_usage() {
    println!(
        "agent-broker — tiered entity profile broker CLI\n\
         \n\
         USAGE:\n\
         \x20 agent-broker [--store <dir>] [--json] whoami\n\
         \x20 agent-broker [--store <dir>] [--json] entity list [--kind <kind>]\n\
         \x20 agent-broker [--store <dir>] [--json] entity get <entity-id> [--thread <id>]\n\
         \x20 agent-broker [--store <dir>] render [--format markdown|json] [--max-bytes 2048]\n\
         \x20 agent-broker [--json] validate <path>\n\
         \n\
         ENV:\n\
         \x20 AGENT_BROKER_STORE_DIR   Default entity profile store directory."
    );
}
