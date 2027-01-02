//! Select and rewrite only report path fields. Embedded source evidence is
//! untouched; a separate set of edits applies to a temporary comparison.
use super::points;
use crate::pyjson::PyVal;
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn directory(key: &str) -> bool {
    matches!(key, "pluginDir" | "rootPath")
}
fn file(key: &str) -> bool {
    matches!(
        key,
        "filePath" | "manifestPath" | "marketplaceFile" | "sourcePath"
    )
}

fn traverse(
    node: &PyVal,
    coordinate: &mut Vec<Value>,
    locations: Option<&BTreeMap<String, (&PyVal, &PyVal)>>,
    paths: &mut Vec<Value>,
    edits: &mut Vec<Value>,
) -> Option<()> {
    for (key, value) in node.as_dict()? {
        if key == "universal" {
            continue;
        }
        coordinate.push(points(key));
        let named_root = key == "name" && node.get("pluginDir") == Some(value);
        if let Some(raw) = value
            .as_str()
            .filter(|_| directory(key) || file(key) || named_root)
        {
            paths.push(points(raw));
            if let Some(locations) = locations {
                let (relative, basename) = locations.get(raw)?;
                let replacement = if directory(key) {
                    relative
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(points)
                        .unwrap_or(points("[outside scan]"))
                } else if named_root {
                    basename.as_str().map(points).unwrap_or(points("plugin"))
                } else {
                    relative.as_str().map(points).unwrap_or(Value::Null)
                };
                edits.push(json!([coordinate, "set", replacement]));
            }
        } else if let Some(entries) = value.as_dict() {
            traverse(value, coordinate, locations, paths, edits)?;
            if key == "evidenceLocation" {
                if let Some((_, field)) = entries.iter().find(|(name, _)| name == "filePath") {
                    let remove = if let (Some(locations), Some(raw)) = (locations, field.as_str()) {
                        !locations.get(raw)?.0.truthy()
                    } else {
                        !field.truthy()
                    };
                    if remove {
                        coordinate.push(points("filePath"));
                        edits.push(json!([coordinate, "delete", null]));
                        coordinate.pop();
                    }
                }
            }
        } else if let Some(rows) = value.as_list() {
            for (index, entry) in rows.iter().enumerate() {
                if entry.as_dict().is_some() {
                    coordinate.push(json!(index));
                    traverse(entry, coordinate, locations, paths, edits)?;
                    coordinate.pop();
                }
            }
        }
        coordinate.pop();
    }
    Some(())
}

pub(super) fn project(request: &PyVal) -> Option<Value> {
    let report = request.get("report")?;
    let with_diff = request.get("with_diff") == Some(&PyVal::Bool(true));
    let mut lookup = BTreeMap::new();
    let locations = if let Some(rows) = request.get("locations") {
        for row in rows.as_list()? {
            let [path, relative, basename] = row.as_list()? else {
                return None;
            };
            if !matches!(relative, PyVal::Null | PyVal::Str(_))
                || !matches!(basename, PyVal::Null | PyVal::Str(_))
                || lookup
                    .insert(path.as_str()?.to_owned(), (relative, basename))
                    .is_some()
            {
                return None;
            }
        }
        Some(&lookup)
    } else {
        None
    };
    let (mut paths, mut edits, mut comparison) = (Vec::new(), Vec::new(), Vec::new());
    traverse(report, &mut Vec::new(), locations, &mut paths, &mut edits)?;
    if with_diff {
        if let Some(rows) = report
            .get("universal")
            .and_then(|v| v.get("findings"))
            .and_then(PyVal::as_list)
        {
            for (index, entry) in rows.iter().enumerate() {
                if entry.as_dict().is_some() {
                    let mut coordinate =
                        vec![points("universal"), points("findings"), json!(index)];
                    traverse(
                        entry,
                        &mut coordinate,
                        locations,
                        &mut paths,
                        &mut comparison,
                    )?;
                }
            }
        }
    }
    if locations.is_none() {
        Some(json!(paths))
    } else {
        Some(json!({"main":edits,"comparison":comparison}))
    }
}
