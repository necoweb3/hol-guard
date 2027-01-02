mod action_portable;
mod action_summary;
mod capability_claims;
mod capability_collection;
mod capability_scalar;
mod pr_comment;
mod release_check_facts;
mod release_printable;
mod release_sbom_document;
mod release_sbom_parse;
mod release_summary;
mod surface;
use crate::pyjson;
mod decision;
mod lifetime;
mod sarif_report;
mod universal;
mod universal_hash;
mod universal_order;
mod wire;
pub(crate) use wire::{read, COMMAND, FEATURE, LARGE_COMMAND, LARGE_FEATURE};
mod finding;
mod markdown;
mod report_json;
mod report_order;
mod trust;
use serde_json::{json, Value};
fn rows(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}
fn points(s: &str) -> Value {
    json!(crate::pyjson::escaped_code_points(s).collect::<Vec<_>>())
}
fn q(v: &str) -> String {
    serde_json::to_string(v).expect("string serializes")
}
fn val(v: &Value) -> String {
    serde_json::to_string(v).expect("value serializes")
}
fn obj(pairs: &[(&str, String)]) -> String {
    format!(
        "{{{}}}",
        pairs
            .iter()
            .map(|(k, v)| format!("{}:{v}", q(k)))
            .collect::<Vec<_>>()
            .join(",")
    )
}
fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}
fn nonempty(v: &Value) -> Option<&str> {
    v.as_str().filter(|x| !x.is_empty())
}
fn area(id: &str) -> Option<&'static str> {
    if id.starts_with("PACKAGED_ARCHIVE_") {
        return Some("Review the bundled tar archives in the release package.");
    }
    match id {
        "SCAN_RESOURCE_BUDGET_EXCEEDED" => Some("Review the package size and scan limits."),
        "UNINSPECTED_PACKAGED_ARCHIVE" => Some("Review the archives in the release package."),
        "CISCO-SCANNER-UNAVAILABLE" => {
            Some("Check the skill analyzer installation in the scan environment.")
        }
        "CISCO-MCP-SCANNER-FAILED" => Some("Check the MCP analyzer run in the scan environment."),
        "CISCO-MCP-SCANNER-UNAVAILABLE" => {
            Some("Check the MCP analyzer installation in the scan environment.")
        }
        _ => None,
    }
}
fn summary(f: &Value) -> String {
    let title = nonempty(&f["description"]).unwrap_or(text(&f["title"]));
    if nonempty(&f["file_path"]).is_none() {
        if let Some(a) = area(text(&f["rule_id"])) {
            return format!("{title} {a}");
        }
    }
    title.to_owned()
}
fn render(row: &Value, surface: &str) -> (Option<String>, String) {
    let f = &row["fact"];
    let id = text(&f["rule_id"]);
    let title = text(&f["title"]);
    let desc = text(&f["description"]);
    let doc = text(&f["docs"]);
    let source = text(&f["source"]);
    let cat = text(&f["category"]);
    let severity = text(&f["severity"]);
    let gap = !f["review_gap"].is_null();
    let medium = source.starts_with("cisco-");
    let confidence = if gap {
        "low"
    } else if medium {
        "medium"
    } else {
        "high"
    };
    let rule_gap = row["rule_has_gap"] == true;
    let rule_confidence = if rule_gap {
        "low"
    } else if medium {
        "medium"
    } else {
        "high"
    };
    let generic = "See each result for the review reason and next step.";
    let review_title = if id == "CISCO-MCP-CREDENTIAL-HARVESTING" {
        "Review credential handling"
    } else {
        "Review child process arguments"
    };
    let rule = if row["first_rule"] == true {
        let help = [
            if rule_gap {
                generic
            } else {
                nonempty(&f["remediation"]).unwrap_or("Review and remediate this finding.")
            }
            .to_owned(),
            format!("Safe example: {}", text(&f["safe"])),
            format!("Avoid: {}", text(&f["dangerous"])),
            "Rerun the original plugin-scanner command from the directory where you ran it.".into(),
        ]
        .join("\n\n");
        Some(obj(&[
            ("id", q(id)),
            ("name", q(if rule_gap { id } else { title })),
            (
                "shortDescription",
                obj(&[("text", q(if rule_gap { review_title } else { title }))]),
            ),
            (
                "fullDescription",
                obj(&[("text", q(if rule_gap { generic } else { desc }))]),
            ),
            ("helpUri", q(doc)),
            ("help", obj(&[("text", q(&help))])),
            (
                "properties",
                obj(&[
                    ("tags", val(&json!([cat, source]))),
                    ("precision", q(rule_confidence)),
                    ("problem.severity", q(severity)),
                    ("docsUrl", q(doc)),
                    ("confidence", q(rule_confidence)),
                ]),
            ),
        ]))
    } else {
        None
    };
    let mut message = summary(f);
    if gap {
        if let Some(rem) = nonempty(&f["remediation"]) {
            message.push(' ');
            message.push_str(rem)
        }
    }
    let mut props = vec![
        ("severity", q(severity)),
        ("category", q(cat)),
        ("source", q(source)),
        ("surface", q(surface)),
        ("docsUrl", q(doc)),
        ("confidence", q(confidence)),
    ];
    if gap {
        props.push(("reviewGap", val(&f["review_gap"])))
    }
    let level = match severity {
        "critical" | "high" => "error",
        "medium" => "warning",
        _ => "note",
    };
    let mut fields = vec![
        ("ruleId", q(id)),
        ("level", q(level)),
        ("message", obj(&[("text", q(&message))])),
        ("properties", obj(&props)),
    ];
    if nonempty(&f["file_path"]).is_some() {
        let mut loc = vec![("artifactLocation", obj(&[("uri", val(&f["file_path"]))]))];
        if f["line_number"].as_i64().is_some_and(|n| n != 0) {
            loc.push(("region", obj(&[("startLine", val(&f["line_number"]))])))
        }
        fields.push((
            "locations",
            format!("[{}]", obj(&[("physicalLocation", obj(&loc))])),
        ));
    }
    (rule, obj(&fields))
}
