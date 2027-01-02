//! Public facts from the Plugin Kit report. Raw arguments, credential values,
//! request headers and file contents never appear in the projection.
use super::{pr_comment::encoded, surface};
use crate::pyjson::escaped_code_points;
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn text(v: &Value, max: usize) -> Option<String> {
    let s = v
        .as_str()?
        .trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c));
    (!s.is_empty()).then(|| encoded(escaped_code_points(s).take(max)))
}
fn count(v: &Value) -> Value {
    if v.as_number()
        .is_some_and(|n| n.to_string().bytes().all(|b| b.is_ascii_digit()))
    {
        v.clone()
    } else {
        json!(0)
    }
}
pub fn project(report: &Value) -> Option<Value> {
    let plugin = &report["plugin"];
    let summary = &report["summary"];
    let mut codes = report["diagnostics"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item["code"].as_str().filter(|s| !s.is_empty()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    codes.sort_by(|a, b| escaped_code_points(a).cmp(escaped_code_points(b)));
    codes.truncate(50);
    let mut runtimes = report["runtimes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| {
            item["runtime"].as_str().map(|s| {
                (
                    encoded(escaped_code_points(s).take(64)),
                    item["supported"] == true,
                )
            })
        })
        .collect::<Vec<_>>();
    runtimes.sort_by(|a, b| escaped_code_points(&a.0).cmp(escaped_code_points(&b.0)));
    let runtimes = runtimes
        .into_iter()
        .map(|(runtime, supported)| json!({"runtime":runtime,"supported":supported}))
        .collect::<Vec<_>>();
    let mut servers = Vec::new();
    if let Some(entries) = plugin["mcp_servers"].as_object() {
        let mut names = entries.keys().collect::<Vec<_>>();
        names.sort_by(|a, b| escaped_code_points(a).cmp(escaped_code_points(b)));
        for name in names {
            let row = &entries[name];
            if !row.is_object() {
                continue;
            }
            if servers.len() == 50 {
                return None;
            }
            servers.push(surface::server_surface(name, row));
        }
    }
    let length = |key: &str| plugin[key].as_u64().unwrap_or(0);
    Some(json!({
        "plugin_name":text(&plugin["name"],200),
        "plugin_version":text(&plugin["version"],100),
        "check_passed":report["passed"]==true,
        "check_errors":count(&summary["errors"]),
        "check_warnings":count(&summary["warnings"]),
        "check_codes":codes,
        "runtimes":runtimes,
        "skills":length("skills"),"commands":length("commands"),"agents":length("agents"),
        "hooks":plugin["hooks"]==true,
        "mcp_servers":servers
    }))
}
