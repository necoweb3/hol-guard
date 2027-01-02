use super::rows;
use serde_json::Value;
pub(super) fn escape(s: &str) -> String {
    let clean = s
        .split(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let mut out = String::new();
    for ch in clean.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '`' => out.push_str("&#96;"),
            '\\' | '*' | '_' | '[' | ']' | '<' | '>' | '!' | '|' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}
fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}
fn esc(v: &Value) -> String {
    escape(text(v))
}
fn number(v: &Value) -> String {
    v.as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| v.to_string())
}
fn heading(lines: &mut Vec<String>, title: &str) {
    lines.extend(["".into(), format!("## {title}"), "".into()]);
}
fn prefix_lines(lines: &mut Vec<String>, v: &Value) {
    lines.extend(rows(v).filter_map(Value::as_str).map(str::to_owned));
}
pub fn render(d: &Value) -> String {
    let mut lines = vec![
        "# Plugin Scanner Report".into(),
        "".into(),
        format!(
            "- {}: `{}`",
            if d["scope"] == "repository" {
                "Repository"
            } else {
                "Plugin"
            },
            esc(&d["plugin_dir"])
        ),
        format!("- Score: **{}/100**", number(&d["score"])),
        format!(
            "- Grade: **{} - {}**",
            text(&d["grade"]),
            text(&d["grade_label"])
        ),
        format!("- Trust: **{}/100**", number(&d["trust_total"])),
        format!(
            "- Ecosystems: **{}**",
            escape(
                &if d["ecosystems"].as_array().is_some_and(|a| !a.is_empty()) {
                    rows(&d["ecosystems"])
                        .map(text)
                        .collect::<Vec<_>>()
                        .join(", ")
                } else {
                    "unknown".into()
                }
            )
        ),
        "".into(),
        "## Findings Summary".into(),
        "".into(),
    ];
    for v in rows(&d["severity_counts"]) {
        lines.push(format!("- {}: {}", text(&v[0]), number(&v[1])));
    }
    prefix_lines(&mut lines, &d["host_lines"]);
    if let Some(s) = d["dependency_sources"]
        .as_object()
        .filter(|m| !m.is_empty())
    {
        heading(&mut lines, "Dependency declarations");
        lines.push(format!("Direct references {} · Local references {} · Exact versions {} · Other requirements {}",number(&s["direct"]),number(&s["local"]),number(&s["exact"]),number(&s["other"])));
        lines.extend(["".into(),"Counts cover scopes in package.json and pyproject.toml. Check lockfiles for resolved versions.".into()]);
        if s["direct"].as_i64().is_some_and(|n| n != 0) {
            lines.push("Review direct URLs and Git sources before installing. Check the expected digest or commit.".into());
        }
    }
    if d["scope"] == "repository" {
        heading(&mut lines, "Local Plugins");
        for p in rows(&d["plugins"]) {
            lines.push(format!(
                "- **{}**: {}/100 ({}), trust {}/100",
                esc(if text(&p["name"]).is_empty() {
                    &p["dir"]
                } else {
                    &p["name"]
                }),
                number(&p["score"]),
                text(&p["grade"]),
                number(&p["trust_total"])
            ));
        }
        if d["skipped"].as_array().is_some_and(|a| !a.is_empty()) {
            heading(&mut lines, "Skipped Marketplace Entries");
            for s in rows(&d["skipped"]) {
                let path = if text(&s["source_path"]).is_empty() {
                    String::new()
                } else {
                    format!(" (`{}`)", esc(&s["source_path"]))
                };
                lines.push(format!(
                    "- **{}**{path}: {}",
                    esc(&s["name"]),
                    esc(&s["reason"])
                ));
            }
        }
    }
    heading(&mut lines, "Categories");
    for c in rows(&d["categories"]) {
        let (points, max) = rows(&c["checks"]).fold((0i64, 0i64), |(p, m), c| {
            (
                p + c["points"].as_i64().unwrap_or(0),
                m + c["max_points"].as_i64().unwrap_or(0),
            )
        });
        lines.push(format!("- **{}**: {points}/{max}", esc(&c["name"])));
    }
    heading(&mut lines, "Top Findings");
    let mut findings: Vec<_> = rows(&d["findings"]).collect();
    findings.sort_by(|a, b| super::finding::compare(a, b));
    if findings.is_empty() {
        lines.push("- No findings detected.".into());
    } else {
        for f in findings.into_iter().take(10) {
            let loc = text(&f["file_path"]);
            let path = if loc.is_empty() {
                String::new()
            } else {
                let loc = if f["line_number"].as_i64().is_some_and(|n| n > 0) {
                    format!("{loc}:{}", f["line_number"])
                } else {
                    loc.into()
                };
                format!(" (`{}`)", escape(&loc))
            };
            lines.push(format!(
                "- **{}** {}{path}",
                text(&f["severity"]).to_uppercase(),
                esc(&f["title"])
            ));
            lines.push(format!("  - {}", escape(&super::summary(f))));
            if !text(&f["remediation"]).is_empty() {
                lines.push(format!("  - Remediation: {}", esc(&f["remediation"])));
            }
            let e = &super::finding::explanation(
                f,
                text(&d["scope"]),
                &d["guidance"][text(&f["rule_id"])],
            );
            lines.push(format!("  - Safe example: {}", esc(&e["safeExample"])));
            lines.push(format!("  - Avoid: {}", esc(&e["dangerousExample"])));
            lines.push(format!("  - Rule: `{}`", esc(&e["stableId"])));
            lines.push(format!("  - Confidence: `{}`", esc(&e["confidence"])));
            lines.push(format!("  - [Rule guidance]({})", text(&e["docsUrl"])));
        }
        lines.extend([
            "".into(),
            "Rerun the original plugin-scanner command from the directory where you ran it.".into(),
        ]);
    }
    if d["trust_domains"].as_array().is_some_and(|a| !a.is_empty()) {
        heading(&mut lines, "Trust Provenance");
        for domain in rows(&d["trust_domains"]) {
            lines.push(format!(
                "- **{}** ({}): {}/100",
                esc(&domain["label"]),
                esc(&domain["spec_id"]),
                number(&domain["score"])
            ));
            for a in rows(&domain["adapters"]) {
                lines.push(format!(
                    "  - {}: {}/100 (weight {})",
                    esc(&a["label"]),
                    number(&a["score"]),
                    number(&a["weight"])
                ));
            }
        }
    }
    heading(&mut lines, "Integration Status");
    for i in rows(&d["integrations"]) {
        lines.push(format!(
            "- **{}**: `{}` - {}",
            esc(&i["name"]),
            esc(&i["status"]),
            esc(&i["message"])
        ));
    }
    if d["coverage"].is_array() {
        lines.push("".into());
        prefix_lines(&mut lines, &d["coverage"]);
    }
    prefix_lines(&mut lines, &d["contributor_review"]);
    lines.join("\n")
}
