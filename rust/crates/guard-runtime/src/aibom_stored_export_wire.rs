//! One-shot request protocol for a stored AIBOM export batch. The protocol
//! returns no report rows until all local trust requests for that batch have
//! been answered against the same exact input and the same observed paths.

use serde::Deserialize;
use serde_json::{json, Value};

use crate::aibom_stored_export_batch::{Batch, MAX_BATCH_BYTES};

pub(crate) const COMMAND: &str = "aibom-stored-export";
pub(crate) const FEATURE: &str = "native-aibom-stored-export-v1";
const SCHEMA: &str = "guard.aibom-stored-export.v1";
pub(crate) const ENCODED_FEATURE: &str = "native-aibom-stored-export-v2";
const ENCODED_SCHEMA: &str = "guard.aibom-stored-export.v2";
pub(crate) const LARGE_COMMAND: &str = "aibom-stored-export-large";
pub(crate) const LARGE_FEATURE: &str = "native-aibom-stored-export-large-v2";
pub(crate) const MAX_ENVELOPE_BYTES: usize = 32 * 1024 * 1024;
const LEGACY_BATCH_BYTES: usize = 1024 * 1024;
const LEGACY_ENVELOPE_BYTES: usize = 3 * LEGACY_BATCH_BYTES;
pub(crate) fn is_command(command: &str) -> bool {
    matches!(command, COMMAND | LARGE_COMMAND)
}
pub(crate) fn read_command(command: &str, reader: impl std::io::Read) -> Result<Value, String> {
    use std::io::Read;
    let limit = if command == LARGE_COMMAND {
        MAX_ENVELOPE_BYTES
    } else {
        crate::MAX_NATIVE_REQUEST_BYTES
    };
    let mut bytes = Vec::new();
    reader
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "native stored export input unavailable".to_owned())?;
    if bytes.len() > limit {
        return Err("native stored export input limit exceeded".into());
    }
    if command == COMMAND && bytes.len() > LEGACY_ENVELOPE_BYTES {
        return Ok(reply("input_limit"));
    }
    Ok(answer(&bytes))
}
const MAX_REPLY_BYTES: usize = 2 * 1024 * 1024;
const MAX_ENCODED_REPLY_BYTES: usize = 64 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema: String,
    action: Action,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Prepare {
        batch: String,
    },
    Complete {
        batch: String,
        binding: String,
        evidence: Vec<Evidence>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    index: usize,
    metadata: String,
}

pub(crate) fn answer(bytes: &[u8]) -> Value {
    let result = evaluate(bytes).unwrap_or_else(|| {
        let schema = if bytes.len() <= MAX_ENVELOPE_BYTES
            && serde_json::from_slice::<Wire>(bytes)
                .is_ok_and(|input| input.schema == ENCODED_SCHEMA)
        {
            ENCODED_SCHEMA
        } else {
            SCHEMA
        };
        json!({"schema":schema,"result":"unavailable"})
    });
    // Keep the original v1 2 MiB bound. V2 delivers one complete result
    // with an explicit, bounded larger allowance, so no request is replayed.
    let limit = if result["schema"] == ENCODED_SCHEMA {
        MAX_ENCODED_REPLY_BYTES
    } else {
        MAX_REPLY_BYTES
    };
    if serde_json::to_vec(&result).is_ok_and(|encoded| encoded.len() < limit) {
        result
    } else {
        json!({"schema":result["schema"],"result":"output_limit"})
    }
}

fn reply(result: &str) -> Value {
    json!({"schema":SCHEMA,"result":result})
}
fn completed(
    batch: Batch,
    evidence: impl IntoIterator<Item = (usize, String)>,
    schema: &str,
) -> Option<Value> {
    if schema == ENCODED_SCHEMA {
        Some(
            json!({"schema":schema,"result":"complete","rows_json":batch.finish_encoded(evidence).ok()?}),
        )
    } else {
        Some(json!({"schema":schema,"result":"complete","rows":batch.finish(evidence).ok()?}))
    }
}
fn evaluate(bytes: &[u8]) -> Option<Value> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Some(reply("input_limit"));
    }
    let input: Wire = serde_json::from_slice(bytes).ok()?;
    if !matches!(input.schema.as_str(), SCHEMA | ENCODED_SCHEMA) {
        return None;
    }
    let schema = input.schema.as_str();
    if schema == SCHEMA && bytes.len() > LEGACY_ENVELOPE_BYTES {
        return Some(reply("input_limit"));
    }
    let (original, completion) = match input.action {
        Action::Prepare { batch } => (batch, None),
        Action::Complete {
            batch,
            binding,
            evidence,
        } => (batch, Some((binding, evidence))),
    };
    let original = original.as_bytes();
    if original.len()
        > if schema == SCHEMA {
            LEGACY_BATCH_BYTES
        } else {
            MAX_BATCH_BYTES
        }
    {
        return Some(json!({"schema":schema,"result":"input_limit"}));
    }
    let batch = Batch::prepare(original).ok()?;
    if let Some((binding, evidence)) = completion {
        if batch.binding(original).ok()? != binding {
            return None;
        }
        return completed(
            batch,
            evidence.into_iter().map(|item| (item.index, item.metadata)),
            schema,
        );
    }
    let needs: Vec<_> = if schema == ENCODED_SCHEMA {
        batch.encoded_requests().ok()?
    } else {
        batch
            .requests()
            .map(|(index, artifact)| json!({"index":index,"artifact":artifact}))
            .collect()
    };
    if needs.is_empty() {
        return completed(batch, [], schema);
    }
    let binding = batch.binding(original).ok()?;
    Some(json!({"schema":schema,"result":"needs_local_trust","binding":binding,"requests":needs}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_command_keeps_the_structured_limit_reply() {
        let bytes = serde_json::to_vec(&json!({"schema":SCHEMA,"action":{"kind":"prepare","batch":" ".repeat(LEGACY_ENVELOPE_BYTES)}})).unwrap();
        assert!(
            bytes.len() > LEGACY_ENVELOPE_BYTES && bytes.len() <= crate::MAX_NATIVE_REQUEST_BYTES
        );
        assert_eq!(
            read_command(COMMAND, bytes.as_slice()).unwrap(),
            reply("input_limit")
        );
    }

    #[test]
    fn encoded_complete_result_is_delivered_once_above_the_v1_reply_limit() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join("notes.md");
        std::fs::write(&file, "Synthetic notes").unwrap();
        // The redactor correctly refuses an undecidable enormous scalar.
        // Many ordinary-sized independently checked strings prove the large
        // response path without depending on a single unbounded match.
        let labels: Vec<_> = (0..1500)
            .map(|i| format!("sample {i}: {}", "synthetic evidence line ".repeat(80)))
            .collect();
        let batch = json!({
            "schema":"guard.aibom-stored-export-batch.v1",
            "cwd":home.path(),"report_home":home.path(),"user_home":home.path(),
            "python_minor":14,"escaped_metadata":true,"snapshot_items":[],
            "rows":[{"harness":"sample","artifact_id":"notes","artifact_name":"notes",
                "artifact_type":"skill_file","config_path":file,"present":true}]
        })
        .to_string();
        let invoke = |action| {
            answer(&serde_json::to_vec(&json!({"schema":ENCODED_SCHEMA,"action":action})).unwrap())
        };
        let first = invoke(json!({"kind":"prepare","batch":&batch}));
        assert_eq!(first["result"], "needs_local_trust");
        let next = invoke(
            json!({"kind":"complete","batch":&batch,"binding":first["binding"],
            "evidence":[{"index":0,"metadata":json!({"versionInfo":{"labels":labels}}).to_string()}]}),
        );
        assert_eq!(next["result"], "complete");
        assert!(serde_json::to_vec(&next).unwrap().len() > MAX_REPLY_BYTES);
        let row: Value = serde_json::from_str(next["rows_json"][0].as_str().unwrap()).unwrap();
        assert_eq!(row["versionInfo"]["labels"], json!(labels));
    }

    #[test]
    fn continuation_is_bound_to_both_input_and_observed_row_plan() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join("notes.md");
        std::fs::write(&file, "Synthetic notes").unwrap();
        let example = |name| {
            json!({
               "schema": "guard.aibom-stored-export-batch.v1",
               "cwd": home.path(),"report_home": home.path(),"user_home": home.path(),
               "python_minor":14,"snapshot_items":[],
               "rows":[{"harness":"sample","artifact_id":"notes","artifact_name":name,
                        "artifact_type":"skill_file","config_path":&file,"present":true}]
            })
            .to_string()
        };
        let batch = example("Example");
        let invoke = |action| {
            answer(&serde_json::to_vec(&json!({"schema":SCHEMA,"action":action})).unwrap())
        };
        let first = invoke(json!({"kind":"prepare","batch": &batch}));
        assert_eq!(first["result"], "needs_local_trust");
        assert!(first.get("rows").is_none());
        assert_eq!(first["requests"][0]["index"], 0);
        let next = |original: &str| {
            invoke(json!({
                "kind":"complete","batch":original,"binding":first["binding"],
                "evidence":[{"index":0,"metadata":r#"{"versionInfo":{"label":"sample"}}"#}]
            }))
        };
        assert_eq!(next(&example("Different"))["result"], "unavailable");
        assert_eq!(next(&batch)["rows"][0]["versionInfo"]["label"], "sample");
        std::fs::remove_file(&file).unwrap();
        let stale = next(&batch);
        assert_eq!(stale["result"], "unavailable");
        assert!(stale.get("rows").is_none());
    }
}
