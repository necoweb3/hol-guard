//! Private bounded native report projection, no file/network operations.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
pub(crate) const COMMAND: &str = "scanner-report-render";
pub(crate) const FEATURE: &str = "native-scanner-report-render-v1";
pub(crate) const LARGE_COMMAND: &str = "scanner-report-render-large";
pub(crate) const LARGE_FEATURE: &str = "native-scanner-report-render-v1-large";
const SCHEMA: &str = "guard.scanner-report-render.v1";
const MAX_INPUT: usize = 32 * 1024 * 1024;
const MAX_OUTPUT: usize = 64 * 1024 * 1024;
const PAGE: usize = 1_400_000;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    schema: String,
    body: String,
    #[serde(default)]
    offset: usize,
}
fn fail() -> Value {
    json!({"schema":SCHEMA,"result":"unavailable"})
}
pub fn answer(raw: &[u8]) -> Value {
    if raw.len() > MAX_INPUT {
        return fail();
    }
    let Ok(f) = serde_json::from_slice::<Frame>(raw) else {
        return fail();
    };
    if f.schema != SCHEMA || f.body.len() > MAX_INPUT {
        return fail();
    }
    let Ok(parsed) = crate::pyjson::parse_unique(&f.body) else {
        return fail();
    };
    if let Some(op) = parsed.get("op").and_then(crate::pyjson::PyVal::as_str) {
        if matches!(
            op,
            "universal_ordered"
                | "coverage_ordered"
                | "dimensions_ordered"
                | "observed_drift_ordered"
                | "dependency_source_counts_ordered"
        ) {
            let Some(output) = super::universal_order::project(&parsed, op) else {
                return fail();
            };
            return page(raw, &f, json!(output));
        }
    }
    if parsed.get("op").and_then(crate::pyjson::PyVal::as_str) == Some("trust_ordered") {
        let Some(output) = super::report_order::trust(&parsed) else {
            return fail();
        };
        return page(raw, &f, json!(output));
    }
    if parsed.get("op").and_then(crate::pyjson::PyVal::as_str) == Some("report_json_ordered") {
        let Some(output) = super::report_order::report(&parsed) else {
            return fail();
        };
        return page(raw, &f, json!(output));
    }
    if parsed.get("op").and_then(crate::pyjson::PyVal::as_str) == Some("action_portable") {
        let Some(output) = super::action_portable::project(&parsed) else {
            return fail();
        };
        return page(raw, &f, output);
    }
    if parsed.get("op").and_then(crate::pyjson::PyVal::as_str) == Some("skill_measured_tools") {
        let Some(output) = super::capability_claims::skill_measured_tools(&parsed) else {
            return fail();
        };
        return page(raw, &f, output);
    }
    if parsed.get("op").and_then(crate::pyjson::PyVal::as_str) == Some("capability_page") {
        let Some(output) = super::capability_claims::project_page(&parsed) else {
            return fail();
        };
        return page(raw, &f, output);
    }
    if parsed.get("op").and_then(crate::pyjson::PyVal::as_str) == Some("release_surface") {
        let Some(d) = raw_projection(&parsed) else {
            return fail();
        };
        let name = d["name"].as_str().unwrap_or("");
        let entry = &d["entry"];
        let output = match d["kind"].as_str() {
            Some("launcher") => json!(super::surface::launcher_identity(name, entry)),
            Some("registry") => json!(super::surface::registry_launch_identity(entry)),
            Some("binding") => json!(super::surface::server_binding(name, entry)),
            Some("host") => json!(super::surface::public_http_host(entry).map(|v| v.0)),
            Some("hosts") => {
                let Some(urls) = entry
                    .as_array()
                    .filter(|urls| urls.len() <= 512 && urls.iter().all(Value::is_string))
                else {
                    return fail();
                };
                json!(urls
                    .iter()
                    .map(|url| super::surface::public_http_host(url).map(|v| v.0))
                    .collect::<Vec<_>>())
            }
            Some("server") => super::surface::server_surface(name, entry),
            _ => return fail(),
        };
        return page(raw, &f, output);
    }
    if parsed.get("op").and_then(crate::pyjson::PyVal::as_str) == Some("release_check") {
        let Some(report) = parsed.get("report").and_then(raw_projection) else {
            return fail();
        };
        let output = super::release_check_facts::project(&report)
            .unwrap_or_else(|| json!({"error":"too_many_mcp_servers"}));
        return page(raw, &f, output);
    }
    if parsed.get("op").and_then(crate::pyjson::PyVal::as_str) == Some("release_evidence_compose") {
        let Some(facts) = parsed.get("facts") else {
            return fail();
        };
        let Ok(result) = crate::runtime_cli::plugin_release_evidence::compose_encoded(facts) else {
            return fail();
        };
        return page(raw, &f, result);
    }
    let Some(d) = parsed.to_json() else {
        return fail();
    };
    if !d.is_object() {
        return fail();
    }
    let output = match super::text(&d["op"]) {
        "capability_collection" => match super::capability_collection::project(&d) {
            Some(value) => value,
            None => return fail(),
        },
        "action_summary" => match super::action_summary::project(&d) {
            Some(value) => value,
            None => return fail(),
        },
        "release_sbom_parse" => match super::release_sbom_parse::project(&d) {
            Some(value) => value,
            None => return fail(),
        },
        "release_sbom_document" => match super::release_sbom_document::project(&d) {
            Some(value) => value,
            None => return fail(),
        },
        "release_summary" => match super::release_summary::project(&d) {
            Some(value) => value,
            None => return fail(),
        },
        "markdown" => json!(super::markdown::render(&d)),
        "pr_scan_comment" | "pr_verify_comment" => {
            if !super::pr_comment::valid_repository(&d) {
                return fail();
            }
            let rendered = if d["op"] == "pr_scan_comment" {
                super::pr_comment::scan(&d)
            } else {
                super::pr_comment::verify(&d)
            };
            json!(crate::pyjson::escaped_code_points(&rendered).collect::<Vec<_>>())
        }
        "decision_evidence" => super::decision::evidence(&d),
        "sarif_report" => match super::sarif_report::checked_report(&d) {
            Some(report) => json!(report),
            None => return fail(),
        },
        _ => return fail(),
    };
    page(raw, &f, output)
}

// Nonfinite scalars in raw check output were never public facts: only
// strings, nonnegative integers, lists and actual booleans are projected.
// Keep this relaxation local to the raw report path, not the evidence composer.
pub(super) fn raw_projection(value: &crate::pyjson::PyVal) -> Option<Value> {
    use crate::pyjson::PyVal;
    match value {
        PyVal::Float(v) if !v.is_finite() => Some(Value::Null),
        PyVal::List(rows) => Some(Value::Array(
            rows.iter()
                .map(raw_projection)
                .collect::<Option<Vec<_>>>()?,
        )),
        PyVal::Dict(rows) => {
            let mut out = serde_json::Map::new();
            for (key, child) in rows {
                out.insert(key.clone(), raw_projection(child)?);
            }
            Some(Value::Object(out))
        }
        _ => value.to_json(),
    }
}
fn page(raw: &[u8], f: &Frame, output: Value) -> Value {
    let Ok(bytes) = serde_json::to_vec(&output) else {
        return fail();
    };
    if bytes.len() > MAX_OUTPUT || f.offset >= bytes.len() {
        return fail();
    }
    let end = bytes.len().min(f.offset.saturating_add(PAGE));
    json!({"schema":SCHEMA,"result":"page","start":f.offset,"next":end,"total":bytes.len(),
      "request_sha256":format!("{:x}",Sha256::digest(raw)),
      "result_sha256":format!("{:x}",Sha256::digest(&bytes)),
      "data":STANDARD.encode(&bytes[f.offset..end])})
}

pub(crate) fn read(command: &str, reader: impl std::io::Read) -> Result<Value, String> {
    use std::io::Read;
    let limit = if command == LARGE_COMMAND {
        MAX_INPUT
    } else {
        3 * 1024 * 1024
    };
    let mut bytes = Vec::new();
    reader
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "scanner report input unavailable".to_owned())?;
    if bytes.len() > limit {
        return Err("scanner report input too large".into());
    }
    Ok(answer(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sarif_receipt_validation_runs_on_the_wire_route() {
        let mut body = json!({"op":"sarif_report","scope":"plugin","tool_version":"1",
            "findings":[{"rule_id":"A","severity":"high","source":"native","file_path":"a","line_number":1}],
            "ordered":[[0,2,0,2]],"winners":[0]});
        let frame =
            |body: &Value| json!({"schema":SCHEMA,"body":body.to_string(),"offset":0}).to_string();
        assert_eq!(answer(frame(&body).as_bytes())["result"], "page");
        body["ordered"][0][3] = json!(0);
        assert_eq!(answer(frame(&body).as_bytes())["result"], "unavailable");
    }
}
