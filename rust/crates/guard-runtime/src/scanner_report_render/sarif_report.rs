use super::{obj, q, render, text};
use serde_json::{json, Value};
use std::collections::BTreeSet;
/// Assemble exact historical SARIF key order and rule/result ordering in Rust.
pub fn report(d: &Value) -> String {
    let mut facts: Vec<&Value> = d["findings"].as_array().into_iter().flatten().collect();
    let gaps: BTreeSet<_> = facts
        .iter()
        .filter(|f| !f["review_gap"].is_null())
        .map(|f| text(&f["rule_id"]))
        .collect();
    facts.sort_by_key(|f| std::cmp::Reverse(super::finding::rank(&f["severity"])));
    let mut seen = BTreeSet::new();
    let mut rules = Vec::new();
    let mut results = Vec::new();
    for f in facts {
        let id = text(&f["rule_id"]);
        let guidance = &d["guidance"][id];
        let explanation = super::finding::explanation(f, text(&d["scope"]), guidance);
        let mut fact = f.clone();
        fact["safe"] = explanation["safeExample"].clone();
        fact["dangerous"] = explanation["dangerousExample"].clone();
        fact["docs"] = explanation["docsUrl"].clone();
        let row =
            json!({"fact":fact,"first_rule":seen.insert(id),"rule_has_gap":gaps.contains(id)});
        let (rule, result) = render(&row, text(&d["scope"]));
        if let Some(rule) = rule {
            rules.push(rule)
        }
        results.push(result);
    }
    let driver = obj(&[
        ("name", q("plugin-scanner")),
        (
            "informationUri",
            q("https://github.com/hashgraph-online/hol-guard"),
        ),
        ("version", q(text(&d["tool_version"]))),
        ("rules", format!("[{}]", rules.join(","))),
    ]);
    let run = obj(&[
        ("tool", obj(&[("driver", driver)])),
        ("results", format!("[{}]", results.join(","))),
    ]);
    obj(&[
        ("version", q("2.1.0")),
        (
            "$schema",
            q("https://json.schemastore.org/sarif-2.1.0.json"),
        ),
        ("runs", format!("[{run}]")),
    ])
}

/// Check supplied categorical projection against the exact report facts before rendering.
pub fn checked_report(d: &Value) -> Option<String> {
    let facts = d["findings"].as_array()?;
    let rows = d["ordered"].as_array()?;
    let declared = d["winners"].as_array()?;
    if rows.len() != facts.len() {
        return None;
    }
    let mut expected: Vec<usize> = (0..facts.len()).collect();
    expected.sort_by_key(|i| std::cmp::Reverse(super::finding::rank(&facts[*i]["severity"])));
    let mut ids = BTreeSet::new();
    let mut winners = Vec::new();
    for (ordinal, row) in expected.into_iter().zip(rows) {
        let f = &facts[ordinal];
        let rank = super::finding::rank(&f["severity"]);
        let level = if rank >= 4 {
            2
        } else if rank == 3 {
            1
        } else {
            0
        };
        let confidence = u8::from(text(&f["source"]).starts_with("cisco-"));
        let location = if text(&f["file_path"]).is_empty() {
            0
        } else if f["line_number"].as_i64().is_some_and(|n| n != 0) {
            2
        } else {
            1
        };
        if *row != json!([ordinal, level, confidence, location]) {
            return None;
        }
        if ids.insert(text(&f["rule_id"])) {
            winners.push(ordinal)
        }
    }
    winners.sort_unstable();
    if declared != json!(winners).as_array()? {
        return None;
    }
    Some(report(d))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn categorical_receipt_must_match_order_winners_and_locations() {
        let input = json!({
            "scope":"plugin","tool_version":"1",
            "findings":[
                {"rule_id":"A","severity":"low","source":"native","file_path":"a","line_number":0},
                {"rule_id":"A","severity":"high","source":"cisco-demo","file_path":"b","line_number":7},
                {"rule_id":"B","severity":"medium","source":"native","file_path":null}
            ],
            "ordered":[[1,2,1,2],[2,1,0,0],[0,0,0,1]],
            "winners":[1,2]
        });
        assert!(checked_report(&input).is_some());
        for field in ["ordered", "winners"] {
            let mut invalid = input.clone();
            invalid[field].as_array_mut().unwrap().reverse();
            assert!(checked_report(&invalid).is_none());
        }
        let mut invalid = input.clone();
        invalid["ordered"][0][3] = json!(0);
        assert!(checked_report(&invalid).is_none());
    }
}
