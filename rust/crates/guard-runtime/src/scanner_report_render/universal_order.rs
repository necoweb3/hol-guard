//! Keep the universal result's historical insertion order without touching
//! its canonical hashes. Source subtrees are copied only from the same
//! authenticated request used by the native semantic projector.
use super::report_order::raw;
use crate::pyjson::PyVal;
use serde_json::Value;

fn fields(kind: &str) -> &'static [&'static str] {
    match kind {
        "root" => &[
            "schemaVersion",
            "artifact",
            "evidence",
            "dimensionEvidence",
            "decision",
            "drift",
            "coverage",
            "artifactGraph",
            "capabilitySnapshot",
            "resultHash",
        ],
        "artifact" => &[
            "artifactKind",
            "sourceRevision",
            "releaseVersion",
            "packageDigest",
            "surfaces",
            "surfaceDigest",
        ],
        "evidence" => &[
            "type",
            "dependencySources",
            "surfaceDigest",
            "producer",
            "scannerVersion",
            "rulesetVersion",
            "sourceRevision",
            "packageDigest",
            "collectedAt",
            "expiresAt",
            "redactionState",
            "coverage",
            "verificationPass",
            "receipts",
            "evidenceHash",
        ],
        "receipts" => &[
            "name",
            "transport",
            "protocolVersion",
            "capabilities",
            "evidenceHash",
            "redacted",
            "timedOut",
            "statusCode",
            "rateLimit",
            "authorizationMetadata",
            "exitCode",
            "capturedStdoutBytes",
            "capturedStderrBytes",
            "discoveryComplete",
            "toolInventorySha256",
        ],
        "rateLimit" => &["stage", "retryAfterSeconds"],
        "dimensionEvidence" => &[
            "securityBehavior",
            "packageProtocolConformance",
            "sourceDependencyProvenance",
            "runtimeBehavior",
            "maintenanceReliability",
            "transparency",
        ],
        "securityBehavior"
        | "packageProtocolConformance"
        | "sourceDependencyProvenance"
        | "runtimeBehavior"
        | "maintenanceReliability"
        | "transparency" => &[
            "coverage",
            "confidence",
            "evidenceHash",
            "collectedAt",
            "expiresAt",
        ],
        "drift" => &[
            "status",
            "changedCapabilities",
            "observedCapabilities",
            "observedCapabilityDigest",
            "baselineCapabilityDigest",
        ],
        "capabilitySnapshot" => &["declared", "observed", "digest", "stdioDiscoveryVerified"],
        "coverage" => &[
            "applicableCheckCount",
            "completedCheckCount",
            "integrationCount",
            "incompleteIntegrationCount",
            "pointsCovered",
            "pointsAvailable",
            "coveragePercent",
            "checkCoveragePercent",
            "coverageFingerprint",
            "analyzerGapCount",
            "analyzerGaps",
        ],
        "dependencySources" => &["local", "direct", "exact", "other"],
        _ => &[],
    }
}
fn q(text: &str) -> String {
    serde_json::to_string(text).expect("encoded string")
}
fn ordered(value: &Value, kind: &str, request: &PyVal) -> String {
    match value {
        Value::Array(items) => format!(
            "[{}]",
            items
                .iter()
                .map(|v| ordered(v, kind, request))
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Object(map) => {
            let mut names = Vec::new();
            if kind == "decision" {
                names.push("eligibility");
                if let Some(rows) = request.get("decision").and_then(PyVal::as_dict) {
                    for (name, _) in rows {
                        if name != "eligibility" && !names.contains(&name.as_str()) {
                            names.push(name);
                        }
                    }
                }
                if !names.contains(&"profile") {
                    names.push("profile");
                }
            } else {
                names.extend(fields(kind).iter().copied());
            }
            names.retain(|key| map.contains_key(*key));
            for key in map.keys().map(String::as_str) {
                if !names.contains(&key) {
                    names.push(key)
                }
            }
            let mut output = Vec::new();
            for key in names {
                let original = match (kind, key) {
                    ("root" | "evidence", "coverage") => request.get("coverage"),
                    ("root", "artifactGraph") => request.get("graph"),
                    ("evidence", "dependencySources") => request.get("dependency_sources"),
                    ("coverage", "analyzerGaps") => request.get("analyzer_gaps"),
                    ("decision", key) if key != "eligibility" && key != "profile" => {
                        request.get("decision").and_then(|v| v.get(key))
                    }
                    _ => None,
                };
                let child = original
                    .map(raw)
                    .unwrap_or_else(|| ordered(&value[key], key, request));
                output.push(format!("{}:{child}", q(key)));
            }
            format!("{{{}}}", output.join(","))
        }
        _ => value.to_string(),
    }
}
pub(super) fn project(request: &PyVal, kind: &str) -> Option<String> {
    let d = request.to_json()?;
    let (value, shape) = match kind {
        "universal_ordered" => (super::universal::project(&d), "root"),
        "coverage_ordered" => (super::decision::coverage(&d), "coverage"),
        "dimensions_ordered" => (
            super::universal::dimension_projection(&d)?,
            "dimensionEvidence",
        ),
        "observed_drift_ordered" => (
            super::universal::observed_drift(
                &d["current"],
                &d["previous"],
                d["task_absence"] == true,
            ),
            "drift",
        ),
        "dependency_source_counts_ordered" => (
            super::universal::dependency_source_counts(&d)?,
            "dependencySources",
        ),
        _ => return None,
    };
    Some(ordered(&value, shape, request))
}
