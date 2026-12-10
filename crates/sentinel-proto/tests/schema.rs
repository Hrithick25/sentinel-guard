#![allow(clippy::unwrap_used)]

//! Keeps `schemas/agent_event.schema.json` in step with the Rust types. The Python
//! evaluation harness and the future Console read that file, so drift must fail CI.
//!
//! Regenerate after an intentional change:  UPDATE_SCHEMA=1 cargo test -p sentinel-proto

use std::{env, fs, path::Path};

#[test]
fn agent_event_schema_is_current() {
    let schema = schemars::schema_for!(sentinel_proto::AgentEvent);
    let generated = serde_json::to_string_pretty(&schema).unwrap() + "\n";
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/agent_event.schema.json");

    let update = env::var_os("UPDATE_SCHEMA").is_some();
    match fs::read_to_string(&path) {
        // Compare as JSON values, not text: key order depends on serde_json features
        // that other workspace crates switch on.
        Ok(existing) if !update => assert_eq!(
            serde_json::from_str::<serde_json::Value>(&existing).unwrap(),
            serde_json::to_value(&schema).unwrap(),
            "AgentEvent schema drifted; run `UPDATE_SCHEMA=1 cargo test -p sentinel-proto` and commit"
        ),
        Err(_) if env::var_os("CI").is_some() => {
            panic!("{} is missing; generate it locally and commit it", path.display())
        }
        _ => {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, generated).unwrap();
        }
    }
}
