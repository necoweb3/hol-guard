//! Pure Actions job-summary and lint presentation from already-public facts.
//! Do not resolve files, infer repository visibility or mutate report output.
use super::{finding::rank, pr_comment::percent, text};
use super::{points, rows};
use crate::pyjson::escaped_code_points;
use serde_json::{json, Value};
use std::collections::BTreeSet;
fn strings(v: &Value) -> impl Iterator<Item = &str> {
    rows(v).filter_map(Value::as_str)
}
fn escape(s: &str) -> String {
    let clean = s
        .split(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let mut out = String::new();
    for c in clean.chars() {
        if "\\`*_[]<>".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}
fn number(v: &Value) -> i64 {
    v.as_i64().unwrap_or(0)
}
fn finding_lines(d: &Value) -> Vec<String> {
    let mut findings = rows(d).collect::<Vec<_>>();
    findings.sort_by(|a, b| {
        rank(&b["severity"])
            .cmp(&rank(&a["severity"]))
            .then_with(|| {
                escaped_code_points(text(&a["rule_id"]))
                    .cmp(escaped_code_points(text(&b["rule_id"])))
            })
            .then_with(|| {
                escaped_code_points(text(&a["file_path"]))
                    .cmp(escaped_code_points(text(&b["file_path"])))
            })
            .then_with(|| number(&a["line_number"]).cmp(&number(&b["line_number"])))
    });
    let mut lines = vec!["".into(), "### Finding details".into(), "".into()];
    if findings.is_empty() {
        lines.push("No findings detected.".into());
        return lines;
    }
    let mut examples = BTreeSet::new();
    for (i, f) in findings.into_iter().enumerate() {
        let rule = text(&f["rule_id"]);
        let path = text(&f["file_path"]);
        let location = if path.is_empty() {
            "Not provided.".into()
        } else if f["line_number"].is_null() {
            escape(path)
        } else {
            escape(&format!("{path}:{}", f["line_number"]))
        };
        let remedy = text(&f["remediation"]);
        lines.extend([
            format!(
                "#### {}. {} - {}",
                i + 1,
                text(&f["severity"]).to_ascii_uppercase(),
                escape(text(&f["title"]))
            ),
            "".into(),
            format!(
                "- Rule ID: {} · [Rule guidance]({})",
                escape(rule),
                text(&f["docs"])
            ),
            format!("- Category: {}", escape(text(&f["category"]))),
            format!("- Source: {}", escape(text(&f["source"]))),
            format!("- Location: {location}"),
            format!("- Description: {}", escape(text(&f["description"]))),
            format!(
                "- Remediation: {}",
                if remedy.is_empty() {
                    "Not provided.".into()
                } else {
                    escape(remedy)
                }
            ),
        ]);
        let example = text(&f["example"]);
        if examples.len() < 10 && !example.is_empty() && examples.insert(rule) {
            lines.push(format!("- Safe example: {}", escape(example)));
        }
        lines.push("".into());
    }
    lines.push("After the fix, push the change and check the new scan on that commit.".into());
    lines
}
fn hint(d: &Value) -> Option<Vec<String>> {
    let repo = text(&d["repository"]);
    let folder = text(&d["folder"]);
    if !escaped_code_points(repo)
        .chain(escaped_code_points(folder))
        .all(|p| char::from_u32(p).is_some())
    {
        return None;
    }
    let repo = percent(repo);
    let path = if folder.is_empty() {
        String::new()
    } else {
        format!("&path={}", percent(folder))
    };
    let attribution = "utm_source=hol-scanner-action&utm_medium=job-summary";
    Some(vec!["".into(),"### Publish on HOL Plugins".into(),"".into(),
        format!("Find this repository's HOL Plugins listing, claim it free and add a live trust badge: [https://hol.org/plugins/connect](https://hol.org/plugins/connect?repo={repo}&{attribution})"),"".into(),
        format!("Check it against the Claude, Codex and Cursor plugin directory submission rules before you submit: [https://hol.org/plugins/preflight](https://hol.org/plugins/preflight?repo={repo}{path}&{attribution})"),"".into(),
        "Shown for public repositories only. Set `publish_hint: false` to hide it.".into()])
}
fn summary(d: &Value) -> Option<Vec<String>> {
    let mut lines = vec![
        "## HOL AI Plugin Scanner".into(),
        "".into(),
        format!("- Mode: {}", text(&d["mode"])),
        format!("- Scope: {}", text(&d["scope"])),
    ];
    for (field, label) in [
        ("scan_failure", "Scan incomplete"),
        ("local_plugin_count", "Local plugins scanned"),
        ("skipped_target_count", "Skipped marketplace entries"),
    ] {
        let v = &d[field];
        if !v.is_null() && v.as_str().is_none_or(|s| !s.is_empty()) {
            lines.push(format!(
                "- {label}: {}",
                v.as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| v.to_string())
            ));
        }
    }
    if !text(&d["score"]).is_empty() {
        lines.push(format!("- Score: {}/100", text(&d["score"])));
    }
    if !text(&d["grade"]).is_empty() {
        lines.push(format!(
            "- Grade: {} - {}",
            text(&d["grade"]),
            text(&d["grade_label"])
        ));
    }
    if !text(&d["max_severity"]).is_empty() && d["scan_failure"].is_null() {
        lines.push(format!("- Max severity: {}", text(&d["max_severity"])));
    }
    if !text(&d["findings_total"]).is_empty() {
        lines.push(format!("- Findings: {}", text(&d["findings_total"])));
    }
    let yes = |v: &Value| if *v == true { "yes" } else { "no" };
    if !d["verify_pass"].is_null() {
        lines.push(format!("- Verification pass: {}", yes(&d["verify_pass"])));
    }
    lines.push(format!(
        "- Submission eligible: {}",
        yes(&d["submission_eligible"])
    ));
    if !text(&d["release_line"]).is_empty() {
        lines.push(text(&d["release_line"]).into());
    }
    let q = &d["quality"];
    if q.is_object() {
        let delta = number(&q["score_delta"]);
        if delta != 0 {
            lines.push(format!("- Adjustment to raw score: {delta:+} points"));
        }
        lines.extend([
            format!("- Check coverage: {}%", q["check_coverage_percent"]),
            format!(
                "- Points earned: {}/{}",
                q["points_covered"], q["points_available"]
            ),
            format!("- Confidence: {}", text(&q["confidence"])),
            format!("- Evidence freshness: {}", text(&q["freshness"])),
            format!("- Evidence age: {}", text(&q["evidence_age"])),
        ]);
        if !text(&q["first_remediation"]).is_empty() {
            lines.push(format!(
                "- First remediation: {}",
                escape(text(&q["first_remediation"]))
            ));
        }
    }
    if d["has_report_path"] == true {
        lines.push("- Report: see the `report_path` output".into());
    }
    if d["has_registry_payload_path"] == true {
        lines.push("- Registry payload: see the `registry_payload_path` output".into());
    }
    let issues = strings(&d["issues"]).collect::<Vec<_>>();
    if !issues.is_empty() {
        lines.push(format!("- Submission issues: {}", issues.join(", ")));
    }
    if matches!(text(&d["mode"]), "scan" | "lint" | "submit") {
        if d["findings"].is_null() {
            lines.extend([
                "".into(),
                "### Findings".into(),
                "".into(),
                "Finding details could not be prepared.".into(),
            ]);
        } else {
            lines.extend(finding_lines(&d["findings"]));
            lines.extend(strings(&d["contributor_lines"]).map(str::to_owned));
        }
    }
    if d["coverage_lines"].is_array() {
        lines.push("".into());
        lines.extend(strings(&d["coverage_lines"]).map(str::to_owned));
    }
    if !text(&d["repository"]).is_empty() && d["mode"] != "submit" && d["scan_failure"].is_null() {
        lines.extend(hint(d)?);
    }
    Some(lines)
}
fn lint(d: &Value) -> String {
    if d["format"] != "json" {
        let mut lines = vec![format!(
            "Lint profile: {} | policy_pass={} | effective_score={}",
            text(&d["profile"]),
            if d["policy_pass"] == true {
                "True"
            } else {
                "False"
            },
            d["score"]
        )];
        lines.extend(rows(&d["findings"]).map(|f| {
            format!(
                "- {} [{}] {}",
                text(&f["rule_id"]),
                text(&f["severity"]),
                text(&f["title"])
            )
        }));
        return lines.join("\n");
    }
    let q = |s: &str| {
        let mut bytes = Vec::new();
        crate::runtime_cli::plugin_release_evidence::string(s, &mut bytes);
        String::from_utf8(bytes).expect("ASCII JSON")
    };
    let found=rows(&d["findings"]).map(|f|format!("    {{\n      \"rule_id\": {},\n      \"severity\": {},\n      \"category\": {},\n      \"title\": {},\n      \"description\": {}\n    }}",q(text(&f["rule_id"])),q(text(&f["severity"])),q(text(&f["category"])),q(text(&f["title"])),q(text(&f["description"])))).collect::<Vec<_>>();
    let items = if found.is_empty() {
        "[]".into()
    } else {
        format!("[\n{}\n  ]", found.join(",\n"))
    };
    format!("{{\n  \"profile\": {},\n  \"policy_pass\": {},\n  \"effective_score\": {},\n  \"findings\": {items}\n}}",q(text(&d["profile"])),d["policy_pass"],d["score"])
}
pub(super) fn project(d: &Value) -> Option<Value> {
    match d["kind"].as_str()? {
        "findings" => Some(json!(finding_lines(&d["findings"])
            .iter()
            .map(|s| points(s))
            .collect::<Vec<_>>())),
        "hint" => Some(json!(hint(d)?
            .iter()
            .map(|s| points(s))
            .collect::<Vec<_>>())),
        "summary" => Some(json!(summary(d)?
            .iter()
            .map(|s| points(s))
            .collect::<Vec<_>>())),
        "lint" => Some(points(&lint(d))),
        "escape" => Some(points(&escape(text(&d["text"])))),
        _ => None,
    }
}
