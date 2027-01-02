//! Pure, bounded presentation of the already-public release evidence.
use super::{points, rows};
use super::{pr_comment::encoded, release_printable::printable, text};
use crate::pyjson::escaped_code_points;
use serde_json::{json, Value};

const KINDS: &[&str] = &[
    "server", "egress", "env", "package", "hooks", "severity", "check",
];
const SEVERITIES: &[&str] = &["none", "info", "low", "medium", "high", "critical"];
fn truth(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|n| n != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}
fn printable_text(s: &str, limit: usize, minor: u64) -> String {
    encoded(
        escaped_code_points(s)
            .filter(|p| printable(*p, minor))
            .take(limit),
    )
}
fn plain(s: &str, limit: usize, minor: u64) -> String {
    let mut out = String::new();
    for c in printable_text(s, limit, minor).chars() {
        if "\\`*_{}[]()<>#+!|~&-".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}
fn offer(value: &Value) -> bool {
    let Some(s) = value.as_str() else {
        return false;
    };
    let Some(q) = s.strip_prefix("https://hol.org/guard/plugins/promote?") else {
        return false;
    };
    (1..=300).contains(&q.len())
        && q.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~%=&-".contains(&b))
}
fn changes(value: &Value, minor: u64) -> Option<(String, Vec<(String, String)>)> {
    let previous = value["previousVersion"]
        .as_str()
        .filter(|s| !s.is_empty())?;
    let mut flags = Vec::new();
    for flag in value["flags"].as_array()? {
        if flags.len() == 20 {
            break;
        }
        let (Some(kind), Some(text)) = (flag["kind"].as_str(), flag["text"].as_str()) else {
            continue;
        };
        if !KINDS.contains(&kind) {
            continue;
        }
        let text = printable_text(text, 300, minor);
        if !text.is_empty() {
            flags.push((kind.to_owned(), text));
        }
    }
    Some((encoded(escaped_code_points(previous).take(100)), flags))
}
fn annotation(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

pub(super) fn project(d: &Value) -> Option<Value> {
    let minor = d["python_minor"]
        .as_u64()
        .filter(|v| (10..=15).contains(v))?;
    match d["kind"].as_str()? {
        "offer" => Some(json!(offer(&d["value"]))),
        "changes" => Some(changes(&d["value"], minor).map_or(Value::Null,|(previous,flags)|json!({
            "previousVersion": points(&previous),
            "flags":flags.into_iter().map(|(kind,text)|json!({"kind":kind,"text":points(&text)})).collect::<Vec<_>>()
        }))),
        "summary" => Some(summary(d, minor)),
        _ => None,
    }
}

fn summary(d: &Value, minor: u64) -> Value {
    let evidence = &d["evidence"];
    let supported = rows(&evidence["runtimes"])
        .filter(|item| item["supported"] == true)
        .map(|item| text(&item["runtimeText"]))
        .collect::<Vec<_>>();
    let server_count = evidence["server_count"].as_u64().unwrap_or(0);
    let name = plain(text(&evidence["plugin_nameText"]), 100, minor);
    let version = plain(text(&evidence["plugin_versionText"]), 100, minor);
    let mut lines = vec![
        "## HOL Plugin Release".into(),
        "".into(),
        format!("- Plugin: {name} {version}").trim_end().to_owned(),
        format!(
            "- Scan: score {} ({}), {} findings, highest severity {}",
            text(&evidence["scoreText"]),
            text(&evidence["gradeText"]),
            text(&evidence["findings_totalText"]),
            text(&evidence["max_severityText"])
        ),
        format!(
            "- Plugin Kit check: {} ({} errors, {} warnings)",
            if truth(&evidence["check_passed"]) {
                "passed"
            } else {
                "failed"
            },
            text(&evidence["check_errorsText"]),
            text(&evidence["check_warningsText"])
        ),
        format!("- Packaged for {} runtimes: {}", supported.len(), {
            let names = supported.join(", ");
            if names.is_empty() {
                "none".into()
            } else {
                names
            }
        }),
        format!(
            "- MCP servers: {server_count}; hooks: {}",
            if truth(&evidence["hooks"]) {
                "yes"
            } else {
                "no"
            }
        ),
    ];
    let sbom = &evidence["sbom"];
    if sbom.is_object() {
        lines.push(format!(
            "- SBOM: CycloneDX {}, {} components, SHA-256 {}",
            plain(text(&sbom["spec_versionText"]), 100, minor),
            plain(text(&sbom["componentsText"]), 100, minor),
            plain(text(&sbom["sha256Text"]), 100, minor)
        ));
    } else {
        lines.push("- SBOM: none, no package-lock.json, uv.lock, pinned requirements or launched packages found".into());
    }
    let mut annotations = Vec::new();
    if d["changes"].is_object() {
        let previous = plain(text(&d["changes"]["previousVersionText"]), 100, minor);
        let flags = rows(&d["changes"]["flagTexts"])
            .map(text)
            .collect::<Vec<_>>();
        if flags.is_empty() {
            lines.push(format!("- Changes since {previous}: nothing new to review"));
        } else {
            lines.push(format!(
                "- Changes since {previous}, review before upgrading:"
            ));
            for flag in flags {
                lines.push(format!("  - {}", plain(flag, 300, minor)));
                annotations.push(format!(
                    "::warning title=HOL Plugin Release::{}",
                    annotation(flag)
                ));
            }
        }
    }
    let attestation = text(&d["attestation_url"]);
    let status = text(&d["status"]);
    let url = text(&d["url"]);
    if !attestation.is_empty() {
        lines.push(format!("- Provenance attestation: {attestation}"));
    }
    if status == "disabled" {
        lines.push("- HOL listing: not sent (register_release is off)".into());
    } else if !url.is_empty() {
        lines.push(format!("- HOL listing: {status}, {url}"));
    } else {
        lines.push(format!("- HOL listing: {status}"));
    }
    if offer(&d["offer_url"]) {
        lines.push(format!("- HOL Blue adds full owner insights and the checkmark to this listing: {} (at most once in 28 days; set `offer_line: false` to hide it)",text(&d["offer_url"])));
    }
    lines.extend([
        "".into(),
        format!("_{}_", text(&evidence["claimText"])),
        "".into(),
    ]);
    let threshold = text(&d["threshold"]);
    let gate = if d["fail_on_check_errors"] == true && evidence["check_passed_is_true"] != true {
        Some("The Plugin Kit check reported errors; see `hol-guard plugin check` locally.".into())
    } else if let Some(level) = SEVERITIES
        .iter()
        .position(|s| *s == threshold)
        .filter(|i| *i > 0)
    {
        SEVERITIES
            .iter()
            .position(|s| evidence["max_severity"] == *s)
            .filter(|i| *i >= level)
            .map(|_| format!("Findings met or exceeded the \"{threshold}\" severity threshold."))
    } else {
        None
    };
    json!({"lines":lines.iter().map(|s|points(s)).collect::<Vec<_>>(),"annotations":annotations.iter().map(|s|points(s)).collect::<Vec<_>>(),"gate":gate.map(|s|points(&s))})
}

#[cfg(test)]
#[test]
fn unicode17_release_summary_admits_ascii_offer() {
    assert_eq!(
        project(
            &json!({"kind":"offer","python_minor":15,"value":"https://hol.org/guard/plugins/promote?plugin=sample"})
        ),
        Some(Value::Bool(true))
    );
}
