use super::{nonempty, summary, text};
use serde_json::{json, Map, Value};
pub fn rank(v: &Value) -> u8 {
    match text(v) {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        _ => 0,
    }
}
pub fn confidence(f: &Value) -> &'static str {
    if !f["review_gap"].is_null() {
        "low"
    } else if text(&f["source"]).starts_with("cisco-") {
        "medium"
    } else {
        "high"
    }
}
pub fn explanation(f: &Value, surface: &str, g: &Value) -> Value {
    let mut loc = Map::new();
    if nonempty(&f["file_path"]).is_some() {
        loc.insert("filePath".into(), f["file_path"].clone());
    }
    if f["line_number"].as_i64().is_some_and(|x| x != 0) {
        loc.insert("lineNumber".into(), f["line_number"].clone());
    }
    let (safe, dangerous) = if g.is_object() {
        (
            text(&g["safe"]).to_owned(),
            text(&g["dangerous"]).to_owned(),
        )
    } else {
        let title = text(&f["title"]).to_lowercase();
        (
            format!(
                "Use a documented safe configuration that avoids {title}, then rerun the scanner."
            ),
            format!("Ship with {title} present or enabled without reviewing its impact."),
        )
    };
    json!({"stableId":f["rule_id"],"confidence":confidence(f),"surface":surface,"evidenceLocation":loc,"summary":summary(f),"safeExample":safe,"dangerousExample":dangerous,"docsUrl":if g.is_object(){&g["docs"]}else{&f["docs"]},"fixable":g["fixable"]==true})
}
pub fn payload(f: &Value, surface: &str, g: &Value, category: bool) -> Value {
    let mut result = json!({"ruleId":f["rule_id"],"severity":f["severity"],"title":f["title"],"description":f["description"],
      "remediation":format!("{} Rerun the original plugin-scanner command from the directory where you ran it.",nonempty(&f["remediation"]).unwrap_or("Review the finding and its safe example.")),
      "filePath":f["file_path"],"lineNumber":f["line_number"],"source":f["source"],"explanation":explanation(f,surface,g)});
    if category {
        result["category"] = f["category"].clone();
    }
    if !f["review_gap"].is_null() {
        result["reviewGap"] = f["review_gap"].clone();
    }
    result
}

/// Match the historical stable severity-only sort. The scanner's original
/// order breaks equal-severity ties in both JSON and Markdown.
pub(super) fn compare(a: &Value, b: &Value) -> std::cmp::Ordering {
    rank(&b["severity"]).cmp(&rank(&a["severity"]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_severity_keeps_input_order_before_top_ten() {
        let mut findings = (0..11)
            .rev()
            .map(|i| json!({"severity": "high", "rule_id": format!("R{i:02}")}))
            .collect::<Vec<_>>();
        findings.push(json!({"severity": "critical", "rule_id": "first"}));
        findings.sort_by(compare);
        assert_eq!(findings[0]["rule_id"], "first");
        assert_eq!(findings[1]["rule_id"], "R10");
        assert_eq!(findings[9]["rule_id"], "R02");
        assert_eq!(findings[11]["rule_id"], "R00");
    }
}
