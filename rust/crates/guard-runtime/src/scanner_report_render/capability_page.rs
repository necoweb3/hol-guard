//! Bounded package-at-a-time native claim aggregation. State is a projection
//! of previously validated local package facts, never a credential or an
//! authority token. The host binds each response to its exact request.
use super::{limit, State, MAX_CLAIMS, MAX_NODES, OPAQUE_KEY, OPAQUE_SCALAR};
use crate::pyjson::{escaped_code_points, PyVal, SURROGATE_ESCAPE, SURROGATE_PLANE_BASE};
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn integer(v: &PyVal) -> Option<u32> {
    match v {
        PyVal::Int(s) => s.parse().ok(),
        _ => None,
    }
}
fn decode_codes(v: &PyVal) -> Option<String> {
    let mut out = String::new();
    let codes = v.as_list()?;
    if codes.len() > 32_768 {
        return None;
    }
    for c in codes {
        let cp = integer(c)?;
        if (0xd800..0xe000).contains(&cp) {
            out.push(SURROGATE_ESCAPE);
            out.push(char::from_u32(SURROGATE_PLANE_BASE + cp - 0xd800)?);
        } else {
            let letter = char::from_u32(cp)?;
            if letter == SURROGATE_ESCAPE {
                out.push(letter);
            }
            out.push(letter);
        }
    }
    Some(out)
}
fn codes(value: &str) -> Vec<u32> {
    escaped_code_points(value).collect()
}
fn resume(v: &PyVal) -> Option<State> {
    if v == &PyVal::Null {
        return Some(State::new());
    }
    let fields = v.as_dict()?;
    if fields.len() != 2 {
        return None;
    }
    let nodes = integer(v.get("nodes")?)? as usize;
    let values = v.get("claims")?.as_list()?;
    if nodes > MAX_NODES || values.len() > MAX_CLAIMS + 1 {
        return None;
    }
    let mut claims = BTreeSet::new();
    let mut total = 0usize;
    for v in values {
        let claim = decode_codes(v)?;
        total = total.saturating_add(claim.len());
        if total > 1024 * 1024 || !claims.insert(claim) {
            return None;
        }
    }
    let state = State {
        nodes,
        values: claims,
    };
    if state.stopped() {
        return None;
    }
    Some(state)
}
// A typed opaque scalar is deliberately not interpreted as a declaration.
// Non-string map keys retain their position for traversal budgets, but
// cannot become textual capabilities or override ordinary keys.
fn transport(value: &PyVal) -> Option<PyVal> {
    Some(match value {
        PyVal::Dict(rows) => {
            if rows.len() == 1 && rows[0].0 == OPAQUE_SCALAR {
                if rows[0].1 != PyVal::Bool(true) {
                    return None;
                }
                PyVal::Null
            } else {
                let mut decoded = Vec::with_capacity(rows.len());
                for (index, (key, child)) in rows.iter().enumerate() {
                    if key == OPAQUE_SCALAR
                        || key
                            .strip_prefix(OPAQUE_KEY)
                            .is_some_and(|suffix| suffix != index.to_string())
                    {
                        return None;
                    }
                    decoded.push((key.clone(), transport(child)?));
                }
                PyVal::Dict(decoded)
            }
        }
        PyVal::List(rows) => PyVal::List(rows.iter().map(transport).collect::<Option<Vec<_>>>()?),
        _ => value.clone(),
    })
}
pub fn project_page(input: &PyVal) -> Option<Value> {
    let fields = input.as_dict()?;
    if fields.len() != 3 || input.get("op")?.as_str()? != "capability_page" {
        return None;
    }
    let mut state = resume(input.get("state")?)?;
    let package = transport(input.get("package")?)?;
    package.as_dict()?;
    state.package(&package);
    let stopped = state.stopped();
    let empty = state.values.remove("");
    let claims = limit(state.values);
    let final_claims = claims.iter().map(|s| codes(s)).collect::<Vec<_>>();
    // Empty portable claims count toward the legacy early stop but are
    // omitted from the final public snapshot.
    let mut next = final_claims.clone();
    if empty {
        next.push(Vec::new());
    }
    let nodes = state.nodes.min(MAX_NODES);
    Some(json!({"stopped":stopped,"claims":final_claims,
        "state":if stopped {Value::Null} else {json!({"nodes":nodes,"claims":next})}}))
}

fn tool_key(name: &str) -> bool {
    super::CATEGORIES[0].1.contains(&name) || name.to_lowercase().ends_with("tools")
}

/// A release receipt can assert unchanged tools only for the raw, untruncated
/// per-skill label set and only while traversal completed within the bound.
pub fn skill_measured_tools(input: &PyVal) -> Option<Value> {
    if input.as_dict()?.len() != 2 || input.get("op")?.as_str()? != "skill_measured_tools" {
        return None;
    }
    let manifest = transport(input.get("manifest")?)?;
    manifest.as_dict()?;
    let mut state = State::new();
    state.extract(&manifest, 0);
    if state.nodes >= MAX_NODES {
        return Some(Value::Bool(false));
    }
    let tools: BTreeSet<&str> = state
        .values
        .iter()
        .filter_map(|label| label.strip_prefix("capability:"))
        .filter(|name| tool_key(name))
        .collect();
    for label in &state.values {
        let (category, name) = label.split_once(':').unwrap_or((label, ""));
        if tool_key(category)
            || category == "integration"
            || (category == "capability" && tools.contains(name))
        {
            continue;
        }
        if super::CATEGORIES.iter().any(|(key, _)| *key == category)
            || matches!(
                category,
                "capability"
                    | "prompt_name"
                    | "launch_package"
                    | "launch_target"
                    | "launch_registry"
            )
        {
            return Some(Value::Bool(false));
        }
        if !label
            .match_indices(':')
            .any(|(at, _)| tools.contains(&label[..at]))
        {
            return Some(Value::Bool(false));
        }
    }
    Some(Value::Bool(true))
}

#[test]
fn release_tool_measurement_reuses_complete_scanner_labels() {
    let project = |manifest: Value| {
        let request = json!({"op":"skill_measured_tools","manifest":manifest});
        let parsed = crate::pyjson::parse(&request.to_string()).unwrap();
        skill_measured_tools(&parsed).unwrap()
    };
    assert_eq!(project(json!({"tools":["weather"]})), Value::Bool(true));
    assert_eq!(
        project(json!({"capabilities":{"custom:tools":["weather"]}})),
        Value::Bool(true)
    );
    assert_eq!(
        project(json!({"capabilities":{"promptſ":[{"name":"review"}]}})),
        Value::Bool(false)
    );
    assert_eq!(
        project(json!({"permissions":["write"]})),
        Value::Bool(false)
    );
    assert_eq!(
        project(json!({"tools":["weather"],"url":"https://example.com"})),
        Value::Bool(false)
    );
    assert_eq!(
        project(json!({"tools":vec!["weather";MAX_NODES]})),
        Value::Bool(false)
    );
}

#[test]
fn prompt_claims_use_unicode_casefold_before_public_filtering() {
    let request = json!({
        "op":"capability_page",
        "package":{"raw_manifest":{"capabilities":{"promptſ":[{"name":"review"}]}}},
        "state":null
    });
    let parsed = crate::pyjson::parse(&request.to_string()).unwrap();
    let reply = project_page(&parsed).unwrap();
    let expected = json!("prompt_name:review"
        .chars()
        .map(u32::from)
        .collect::<Vec<_>>());
    assert!(reply["claims"].as_array().unwrap().contains(&expected));
}

#[test]
fn side_effect_false_strings_use_unicode_casefold() {
    let project = |write: &str| {
        let request = json!({
            "op": "capability_page",
            "package": {"raw_manifest": {"write": write}},
            "state": null
        });
        let parsed = crate::pyjson::parse(&request.to_string()).unwrap();
        project_page(&parsed).unwrap()
    };
    for value in ["false", "FALSE", " falſe "] {
        assert_eq!(project(value)["claims"], json!([]));
    }
    assert!(!project("file.txt")["claims"].as_array().unwrap().is_empty());
}

#[test]
fn repeated_manifest_list_reuses_native_node_budget() {
    let run = |raw: Value| {
        let request = json!({"op":"capability_page","package":{"raw_manifest":raw},"state":null});
        let parsed = crate::pyjson::parse(&request.to_string()).unwrap();
        project_page(&parsed).unwrap()
    };
    let item = json!({"name":"review"});
    let repeated = json!({(super::REPEAT):[5,item.clone()]});
    let expanded = json!([item.clone(), item.clone(), item.clone(), item.clone(), item]);
    assert_eq!(
        run(json!({"prompts":repeated})),
        run(json!({"prompts":expanded}))
    );
    let mut aliased = json!(["review"]);
    for _ in 0..8 {
        aliased = json!({(super::REPEAT):[20,aliased]});
    }
    let result = run(json!({"tools":aliased}));
    assert_eq!(result["claims"], json!([]));
    assert_eq!(result["stopped"], true);
}
