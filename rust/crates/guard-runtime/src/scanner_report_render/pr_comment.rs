//! Pure GitHub Markdown rendering. Network posting and authority remain
//! outside this module. Only already-public finding/quality facts enter.
use super::rows;
use super::{markdown::escape, text};
use crate::pyjson::{escaped_code_points, SURROGATE_ESCAPE, SURROGATE_PLANE_BASE};
use serde_json::Value;

pub(super) fn encoded(points: impl IntoIterator<Item = u32>) -> String {
    let mut result = String::new();
    for point in points {
        if let Some(c) = char::from_u32(point) {
            if c == SURROGATE_ESCAPE {
                result.push(c);
            }
            result.push(c);
        } else {
            result.push(SURROGATE_ESCAPE);
            result.push(
                char::from_u32(SURROGATE_PLANE_BASE + point - 0xd800).expect("surrogate scalar"),
            );
        }
    }
    result
}
fn number(v: &Value) -> i64 {
    v.as_i64().unwrap_or(0)
}
fn clean(s: &str) -> String {
    s.split(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}
fn display(s: &str, limit: usize) -> String {
    let value = clean(s);
    let short = if escaped_code_points(&value).count() > limit {
        let prefix = encoded(escaped_code_points(&value).take(limit));
        format!("{}…", prefix.trim_end())
    } else {
        value
    };
    escape(&short).replace('@', "&#64;")
}
fn location(f: &Value) -> String {
    let path = text(&f["file_path"]);
    if path.is_empty() {
        return "Repository".into();
    }
    let suffix = if f["line_number"].is_null() {
        String::new()
    } else {
        format!(":{}", f["line_number"])
    };
    let path = clean(path);
    let count = escaped_code_points(&path).count();
    let path = if count > 160 {
        format!("…{}", encoded(escaped_code_points(&path).skip(count - 159)))
    } else {
        path
    };
    if path.contains(['`', '|']) {
        display(&format!("{path}{suffix}"), 220)
    } else {
        format!("`{path}{suffix}`")
    }
}
fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|first| first.to_uppercase().collect::<String>() + &c.as_str().to_lowercase())
        .unwrap_or_default()
}
pub(super) fn percent(s: &str) -> String {
    let mut out = String::new();
    let plain = escaped_code_points(s)
        .map(char::from_u32)
        .collect::<Option<String>>()
        .expect("repository URL accepts UTF-8 only");
    for b in plain.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char)
        } else if b == b' ' {
            out.push('+')
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}
fn listing(lines: &mut Vec<String>, repo: &str) {
    if repo.is_empty() {
        return;
    }
    lines.extend(["".into(),format!("[View listing and advisories](https://hol.org/plugins/connect?repo={}&utm_source=hol_marketplace&utm_medium=plugins_pr_comment) · [What the scan can and cannot detect](https://hol.org/plugins/trust-score/scan-limits?utm_source=hol_marketplace&utm_medium=plugins_pr_comment&utm_content=scan_limits)",percent(repo))]);
}
fn breakdown(lines: &mut Vec<String>, d: &Value) {
    let mut categories = Vec::new();
    let (mut total, mut maximum) = (0, 0);
    for category in rows(&d["categories"]) {
        let (mut earned, mut available, mut incomplete, mut applicable) = (0, 0, 0, false);
        for c in rows(&category["checks"]) {
            earned += number(&c["points"]);
            available += number(&c["max_points"]);
            if c["applicable"] == true {
                applicable = true;
                if c["completed"] != true {
                    incomplete += 1
                }
            }
        }
        if earned == 0 && available == 0 && !applicable {
            continue;
        }
        total += earned;
        maximum += available;
        let status = if incomplete > 0 {
            format!("{incomplete} incomplete")
        } else {
            "Complete".into()
        };
        let icon = if earned == available && incomplete == 0 {
            "✅"
        } else {
            "⚠️"
        };
        let points = if available == 0 {
            "Unscored".into()
        } else {
            format!("{earned}/{available}")
        };
        categories.push(format!(
            "| {icon} {} | {points} | {status} |",
            display(text(&category["name"]), 80)
        ));
    }
    let points = if maximum == 0 {
        String::new()
    } else {
        format!(" · {total}/{maximum} points")
    };
    lines.extend([
        "<details>".into(),
        format!("<summary>📊 Score breakdown{points}</summary>"),
        "".into(),
    ]);
    if !categories.is_empty() {
        lines.extend([
            "| Category | Points | Checks |".into(),
            "| --- | ---: | --- |".into(),
        ]);
        lines.extend(categories);
        lines.push("".into());
    }
}
pub(super) fn valid_repository(d: &Value) -> bool {
    escaped_code_points(text(&d["listing_repository"])).all(|point| char::from_u32(point).is_some())
}
pub fn scan(d: &Value) -> String {
    let count = d["count"].as_u64().unwrap_or(0) as usize;
    let selected = rows(&d["findings"]).collect::<Vec<_>>();
    let first = d.get("first").filter(|value| value.is_object());
    let severity = text(&d["severity"]);
    let requirements = rows(&d["requirements"]).map(text).collect::<Vec<_>>();
    let passed = d["passed"] == true;
    let coverage = number(&d["quality"]["coverage"]);
    let status = if !passed {
        "❌ Scan failed"
    } else if count > 0 {
        "⚠️ Scan passed with findings"
    } else if coverage < 100 {
        "⚠️ Scan passed with limited coverage"
    } else {
        "✅ Scan passed"
    };
    let guidance = if !passed {
        let message = requirements
            .iter()
            .map(|r| display(r, 220))
            .collect::<Vec<_>>()
            .join(" ");
        if message.is_empty() {
            "The selected policy failed. Review the workflow summary.".into()
        } else {
            message
        }
    } else if count > 0 {
        let minimum = number(&d["minimum_score"]);
        let threshold = if minimum == 0 {
            "No minimum score is set.".into()
        } else {
            format!("The minimum score is {minimum}.")
        };
        format!("{threshold} The current policy allows these findings.")
    } else if coverage < 100 {
        "No findings in the checks that ran. Check coverage is limited.".into()
    } else {
        "No findings. No changes required by this policy.".into()
    };
    let mut lines = vec![
        "<!-- hol-guard-pr-comment -->".into(),
        format!("## {status} · HOL Guard"),
        "".into(),
        guidance,
        "".into(),
        "| Score | Findings | Max severity | Coverage |".into(),
        "| --- | ---: | --- | ---: |".into(),
        format!(
            "| **{}/100** ({}) | **{count}** | {} | {coverage}% |",
            d["score"],
            text(&d["grade"]),
            capitalize(severity)
        ),
    ];
    if let Some(f) = first {
        lines.extend([
            "".into(),
            format!(
                "**Review first** · {} · {}",
                display(text(&f["title"]), 220),
                location(f)
            ),
        ]);
        if !text(&f["remediation"]).is_empty() {
            lines.extend(["".into(), display(text(&f["remediation"]), 360)])
        }
    }
    if !text(&d["release_line"]).is_empty() {
        lines.extend(["".into(), text(&d["release_line"]).into()])
    }
    if !selected.is_empty() {
        let shown = selected.len();
        let label = if shown < count {
            format!("Top {shown} of {count} findings")
        } else if count == 1 {
            "Finding".into()
        } else {
            "Findings".into()
        };
        lines.extend([
            "".into(),
            "<details>".into(),
            format!("<summary>📍 {label} by location</summary>"),
            "".into(),
            "| Severity | Finding | Location |".into(),
            "| --- | --- | --- |".into(),
        ]);
        for f in selected {
            let mut title = display(text(&f["title"]), 120);
            if d["detailed"] == true {
                title.push_str(&format!(" ({})", display(text(&f["rule_id"]), 64)));
                if !text(&f["remediation"]).is_empty() {
                    title.push_str(&format!("<br>{}", display(text(&f["remediation"]), 220)))
                }
            }
            lines.push(format!(
                "| {} | {title} | {} |",
                capitalize(text(&f["severity"])),
                location(f)
            ));
        }
        if shown < count {
            lines.extend([
                "".into(),
                format!("{} more in the scan results.", count - shown),
            ])
        }
        lines.extend(["".into(), "</details>".into()]);
    }
    lines.push("".into());
    breakdown(&mut lines, d);
    let delta = number(&d["quality"]["score_delta"]);
    if delta != 0 {
        lines.push(format!("- Adjustment to raw score: `{delta:+}` points"))
    }
    lines.push(format!(
        "- Policy profile: `{}`",
        escape(text(&d["profile"]))
    ));
    lines.push(format!(
        "- Confidence: `{}`",
        text(&d["quality"]["confidence"])
    ));
    lines.push(format!(
        "- Evidence freshness: `{}` · Age at scan: `{}`",
        text(&d["quality"]["freshness"]),
        text(&d["quality"]["age"])
    ));
    let plugins = number(&d["plugin_count"]);
    let skipped = number(&d["skipped_count"]);
    if d["scope"] == "repository" && (plugins > 0 || skipped > 0) {
        lines.push(format!(
            "- Local plugins: {plugins} · Skipped entries: {skipped}"
        ))
    }
    lines.extend(["".into(), "</details>".into()]);
    listing(&mut lines, text(&d["listing_repository"]));
    lines.join("\n")
}
pub fn verify(d: &Value) -> String {
    let cases = rows(&d["cases"]).collect::<Vec<_>>();
    let total = d["count"].as_u64().unwrap_or(0) as usize;
    let status = if d["verify_pass"] == true {
        "pass"
    } else {
        "blocked"
    };
    let mut lines = vec![
        "<!-- hol-guard-pr-comment -->".into(),
        "## Guard verification".into(),
        "".into(),
        format!("- Verdict: `{status}`"),
        format!("- Checks: `{total}`"),
    ];
    if d["detailed"] == true {
        for c in cases.into_iter().filter(|c| c.is_object()) {
            let icon = if c["passed"] == true { "✅" } else { "⚠️" };
            lines.push(format!(
                "- {icon} `{}` {}: {}",
                escape(text(&c["component"])),
                escape(text(&c["name"])),
                escape(text(&c["message"]))
            ));
        }
    }
    listing(&mut lines, text(&d["listing_repository"]));
    lines.join("\n")
}
