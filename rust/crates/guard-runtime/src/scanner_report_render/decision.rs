use super::rows;
use super::{text, universal_hash::hash};
use serde_json::{json, Value};
fn integer(v: &Value) -> i64 {
    v.as_i64().unwrap_or(0)
}
fn round_percent(n: i64, d: i64) -> i64 {
    if d == 0 {
        0
    } else {
        (100.0 * n as f64 / d as f64).round_ties_even() as i64
    }
}
pub fn coverage(d: &Value) -> Value {
    let mut basis = Vec::new();
    let (mut count, mut completed, mut points, mut covered) = (0, 0, 0, 0);
    for cat in rows(&d["categories"]) {
        for c in rows(&cat["checks"]) {
            if c["applicable"] != true {
                continue;
            }
            count += 1;
            let max = integer(&c["max_points"]);
            points += max;
            if c["completed"] == true {
                completed += 1;
                covered += max.min(integer(&c["points"]).max(0))
            }
            basis.push((
                text(&cat["name"]),
                text(&c["name"]),
                max,
                c["completed"] == true,
            ));
        }
    }
    basis.sort_by(|a, b| {
        crate::pyjson::escaped_code_points(a.0)
            .cmp(crate::pyjson::escaped_code_points(b.0))
            .then_with(|| {
                crate::pyjson::escaped_code_points(a.1).cmp(crate::pyjson::escaped_code_points(b.1))
            })
            .then_with(|| (a.2, a.3).cmp(&(b.2, b.3)))
    });
    // Existing native analyzer availability returns its exact comparison-basis
    // tuples and redacted gap IDs; this operation owns the coverage arithmetic,
    // stable ordering and fingerprint.
    let mut integrations: Vec<_> = rows(&d["analyzer_basis"])
        .map(|v| {
            (
                text(&v[0]),
                rows(&v[1]).filter_map(Value::as_str).collect::<Vec<_>>(),
            )
        })
        .collect();
    integrations.sort_by(|a, b| {
        crate::pyjson::escaped_code_points(a.0)
            .cmp(crate::pyjson::escaped_code_points(b.0))
            .then_with(|| {
                a.1.iter()
                    .map(|s| crate::pyjson::escaped_code_points(s).collect::<Vec<_>>())
                    .cmp(
                        b.1.iter()
                            .map(|s| crate::pyjson::escaped_code_points(s).collect::<Vec<_>>()),
                    )
            })
    });
    let mut gaps: Vec<_> = rows(&d["analyzer_gaps"]).map(|g| text(&g["id"])).collect();
    gaps.sort_by(|a, b| {
        crate::pyjson::escaped_code_points(a).cmp(crate::pyjson::escaped_code_points(b))
    });
    let basis = json!({"version":"coverage-basis.v1","profile":d["profile"],"checks":basis,"integrations":integrations,"analyzerGaps":gaps});
    json!({"applicableCheckCount":count,"completedCheckCount":completed,"integrationCount":d["integration_count"],
       "incompleteIntegrationCount":d["incomplete_count"],"pointsCovered":covered,"pointsAvailable":points,
       "coveragePercent":round_percent(covered,points),"checkCoveragePercent":round_percent(completed,count),"coverageFingerprint":hash(&basis),
       "analyzerGapCount":gaps.len(),"analyzerGaps":d["analyzer_gaps"]})
}
fn digest(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
fn capability(v: &Value) -> bool {
    matches!(
        text(v),
        "tools" | "resources" | "prompts" | "logging" | "completions" | "tasks" | "extensions"
    )
}
fn successful(t: &Value) -> bool {
    t["transport"] == "stdio"
        && t["discoveryComplete"] == true
        && t["timed_out"] == false
        && t["returncode"].as_i64() == Some(0)
}
fn retained(t: &Value) -> bool {
    if !t.is_object() {
        return false;
    }
    if !t["protocolVersion"].is_null()
        && !matches!(
            text(&t["protocolVersion"]),
            "2026-07-28" | "2025-11-25" | "2025-06-18" | "2025-03-26"
        )
    {
        return false;
    }
    if t.get("capabilities").is_some_and(|v| {
        v.as_array()
            .is_none_or(|a| a.iter().any(|x| !capability(x)))
    }) {
        return false;
    }
    if rows(&t["capabilities"]).any(|x| x == "tasks")
        && (t["transport"] != "stdio" || t["protocolVersion"] != "2025-11-25")
    {
        return false;
    }
    let kind = t.get("evidenceType").map(text).unwrap_or("behavior");
    if !matches!(
        (kind, text(&t["transport"])),
        ("behavior", "stdio") | ("remote", "streamable-http")
    ) || t["redacted"] != true
        || !t["timed_out"].is_boolean()
        || !digest(&t["evidenceHash"])
    {
        return false;
    }
    t["transport"] != "streamable-http"
        || t["returncode"]
            .as_i64()
            .is_some_and(|n| (100..=599).contains(&n))
}
pub fn traces(d: &Value) -> Value {
    let v = &d["verification"];
    let attempted = rows(&v["traces"])
        .filter(|t| t["transport"] == "stdio")
        .count();
    let accepted: Vec<_> = rows(&v["traces"]).filter(|t| retained(t)).collect();
    let stdio: Vec<_> = accepted
        .iter()
        .copied()
        .filter(|t| t["transport"] == "stdio")
        .collect();
    let failed = rows(&v["cases"]).any(|c| {
        c["component"] == "mcp"
            && c["passed"] == false
            && c["name"]
                .as_str()
                .is_some_and(|s| s.starts_with("stdio ") || s.contains(" · stdio "))
    });
    let complete =
        !failed && attempted > 0 && stdio.len() == attempted && stdio.iter().all(|t| successful(t));
    let verified = complete && d["verify_pass"] == true && !v.is_null() && v["verify_pass"] == true;
    json!({"traces":accepted,"runtime_verified":verified,"behavior_incomplete":failed||(attempted>0&&!verified),"discovery_complete":complete,"has_stdio":!stdio.is_empty(),"has_remote":accepted.iter().any(|t|t["transport"]=="streamable-http")})
}

pub fn evidence(d: &Value) -> Value {
    let traces = traces(d);
    let mut request = json!({"timestamp":d["timestamp"],"now":d["now"],"overrides":d["overrides"]});
    request["has_stdio"] = traces["has_stdio"].clone();
    request["has_remote"] = traces["has_remote"].clone();
    let lifetime = super::lifetime::project(&request);
    json!({"receipts":traces,"lifetime":lifetime})
}
