//! Preserve the historical report's field order and unchanged opaque subtrees.
use crate::pyjson::PyVal;
use serde_json::Value;

fn q(text: &str) -> String {
    serde_json::to_string(text).expect("encoded string")
}

pub(super) fn raw(value: &PyVal) -> String {
    match value {
        PyVal::Dict(rows) => format!(
            "{{{}}}",
            rows.iter()
                .map(|(key, child)| format!("{}:{}", q(key), raw(child)))
                .collect::<Vec<_>>()
                .join(",")
        ),
        PyVal::List(rows) => format!("[{}]", rows.iter().map(raw).collect::<Vec<_>>().join(",")),
        PyVal::Str(text) => q(text),
        PyVal::Int(digits) => digits.clone(),
        PyVal::Float(number) if number.is_nan() => "NaN".into(),
        PyVal::Float(number) if *number == f64::INFINITY => "Infinity".into(),
        PyVal::Float(number) if *number == f64::NEG_INFINITY => "-Infinity".into(),
        PyVal::Float(_) => value.scalar_text().expect("float text"),
        PyVal::Bool(b) => b.to_string(),
        PyVal::Null => "null".into(),
    }
}

fn fields(kind: &str) -> &'static [&'static str] {
    match kind {
        "root" => &[
            "schema_version",
            "contributorReview",
            "tool_version",
            "profile",
            "policy_pass",
            "verify_pass",
            "scope",
            "score",
            "raw_score",
            "effective_score",
            "grade",
            "ecosystems",
            "packages",
            "summary",
            "trust",
            "categories",
            "findings",
            "timestamp",
            "pluginDir",
            "universal",
            "verification",
            "releaseDiff",
            "repository",
            "plugins",
            "skippedTargets",
            "guardCoverage",
        ],
        "packages" => &[
            "ecosystem",
            "packageKind",
            "rootPath",
            "manifestPath",
            "name",
            "version",
            "hostFormat",
        ],
        "summary" => &["gradeLabel", "findings", "integrations"],
        "integrations" => &["name", "status", "message", "findingsCount", "metadata"],
        "categories" => &["name", "score", "max", "checks"],
        "checks" => &[
            "name",
            "passed",
            "points",
            "maxPoints",
            "message",
            "findings",
        ],
        "findings" => &[
            "ruleId",
            "severity",
            "title",
            "description",
            "remediation",
            "filePath",
            "lineNumber",
            "source",
            "explanation",
            "category",
            "reviewGap",
        ],
        "explanation" => &[
            "stableId",
            "confidence",
            "surface",
            "evidenceLocation",
            "summary",
            "safeExample",
            "dangerousExample",
            "docsUrl",
            "fixable",
        ],
        "evidenceLocation" => &["filePath", "lineNumber"],
        "trust" => &["total", "execution", "domains"],
        "execution" => &["includeExternal", "computedAt"],
        "domains" => &["domain", "label", "score", "spec", "profile", "adapters"],
        "spec" => &["id", "version", "path", "derivedFrom"],
        "profile" => &["id", "version"],
        "adapters" => &[
            "id",
            "label",
            "weight",
            "contributionMode",
            "applicable",
            "emitted",
            "includedInDenominator",
            "score",
            "components",
        ],
        "components" => &["key", "score", "rationale", "evidence"],
        "repository" => &["marketplaceFile", "localPluginCount"],
        "plugins" => &["name", "pluginDir", "score", "grade", "trust", "summary"],
        "skippedTargets" => &["name", "reason", "sourcePath"],
        _ => &[],
    }
}

fn source<'a>(kind: &str, key: &str, input: Option<&'a PyVal>) -> Option<&'a PyVal> {
    let input = input?;
    match (kind, key) {
        ("root", "contributorReview") => input.get("contributor_review"),
        ("root", "guardCoverage") => input.get("guard_coverage"),
        ("root", "verification") => input.get("verification_payload"),
        ("root", "releaseDiff") => input.get("release_diff"),
        ("root", "universal") => input.get("universal"),
        ("packages", "hostFormat") => input.get("host_format"),
        ("root", "summary" | "trust") => input.get("result"),
        ("root", "plugins") => input.get("result")?.get("plugin_results"),
        ("root", "packages" | "categories" | "findings") => input.get("result")?.get(key),
        ("root", "skippedTargets") => input.get("result")?.get("skipped_targets"),
        ("plugins", "summary" | "trust") => Some(input),
        ("summary", "findings") => input.get("severity_counts"),
        ("trust", "domains") => input.get("trust_report")?.get("domains"),
        _ => input.get(key),
    }
}

fn opaque(kind: &str, key: &str) -> bool {
    matches!(
        (kind, key),
        (
            "root",
            "contributorReview" | "universal" | "verification" | "guardCoverage" | "releaseDiff"
        ) | ("summary", "findings")
            | ("integrations", "metadata")
            | ("packages", "hostFormat")
    )
}

fn ordered(value: &Value, kind: &str, input: Option<&PyVal>) -> String {
    match value {
        Value::Array(rows) => format!(
            "[{}]",
            rows.iter()
                .enumerate()
                .map(|(i, child)| ordered(
                    child,
                    kind,
                    input.and_then(PyVal::as_list).and_then(|rows| rows.get(i))
                ))
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Object(map) => {
            let keys = fields(kind);
            let mut names = keys
                .iter()
                .copied()
                .filter(|key| map.contains_key(*key))
                .collect::<Vec<_>>();
            names.extend(
                map.keys()
                    .map(String::as_str)
                    .filter(|name| !keys.contains(name)),
            );
            format!(
                "{{{}}}",
                names
                    .into_iter()
                    .map(|key| {
                        let original = source(kind, key, input);
                        let child = if opaque(kind, key) {
                            original.map(raw).unwrap_or_else(|| value[key].to_string())
                        } else {
                            ordered(&value[key], key, original)
                        };
                        format!("{}:{child}", q(key))
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        _ => value.to_string(),
    }
}

pub(super) fn report(request: &PyVal) -> Option<String> {
    let d = super::wire::raw_projection(request)?;
    let mut output = super::report_json::render(&d);
    if d["has_release_baseline"] == true {
        output["releaseDiff"] = Value::Null;
    }
    Some(ordered(&output, "root", Some(request)))
}

pub(super) fn trust(request: &PyVal) -> Option<String> {
    let d = request.to_json()?;
    Some(ordered(
        &super::trust::serialize(&d),
        "trust",
        Some(request),
    ))
}
