use super::rows;
use super::{text, universal_hash::hash};
use serde_json::{json, Value};
use std::collections::BTreeSet;
fn successful(t: &Value) -> bool {
    t["transport"] == "stdio"
        && t["discoveryComplete"] == true
        && t["timed_out"] == false
        && t["returncode"].as_i64() == Some(0)
}
fn digest(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
fn observation(s: &str) -> bool {
    matches!(
        s,
        "transport:stdio"
            | "transport:streamable-http"
            | "transport:runtime"
            | "capability:tools"
            | "capability:resources"
            | "capability:prompts"
            | "capability:logging"
            | "capability:completions"
            | "capability:tasks"
            | "capability:extensions"
    )
}
fn snapshot(traces: &Value, declared: &Value, verified: bool) -> Value {
    let mut observed = BTreeSet::new();
    for t in rows(traces) {
        if t["timed_out"] == true || (t["transport"] == "stdio" && !successful(t)) {
            continue;
        }
        observed.insert(format!("transport:{}", text(&t["transport"])));
        observed.extend(
            rows(&t["capabilities"])
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(|s| format!("capability:{s}")),
        );
    }
    if observed.iter().any(|s| !observation(s))
        || (observed.is_empty() && declared.as_array().is_none_or(Vec::is_empty))
    {
        return Value::Null;
    }
    let mut result = json!({"declared":declared,"observed":observed});
    result["digest"] = json!(hash(&result));
    if verified {
        result["stdioDiscoveryVerified"] = true.into();
    }
    result
}
fn valid(v: &Value) -> bool {
    let Some(d) = v["declared"].as_array() else {
        return false;
    };
    let Some(o) = v["observed"].as_array() else {
        return false;
    };
    d.len() <= 512
        && o.len() <= 10
        && !(d.is_empty() && o.is_empty())
        && d.iter().all(|x| {
            x.as_str().is_some_and(|s| {
                !s.is_empty() && crate::pyjson::escaped_code_points(s).count() <= 512
            })
        })
        && o.iter().all(|x| x.as_str().is_some_and(observation))
        && (!o.iter().any(|x| x == "transport:stdio") || v["stdioDiscoveryVerified"] == true)
        && v["digest"] == hash(&json!({"declared":d,"observed":o}))
}
fn drift(current: &Value, previous: &Value, task_absence: bool) -> Value {
    let unknown = json!({"status":"unknown","changedCapabilities":[]});
    if !valid(current) || current["observed"].as_array().is_none_or(Vec::is_empty) {
        return unknown;
    }
    if !previous.is_null()
        && (!valid(previous) || previous["observed"].as_array().is_none_or(Vec::is_empty))
    {
        return unknown;
    }
    observed_drift(current, previous, task_absence)
}

// Callers supply only the observed public labels from validated snapshots.
// The declared label arrays and arbitrary snapshot metadata never cross
// this narrower report boundary.
pub(super) fn observed_drift(current: &Value, previous: &Value, task_absence: bool) -> Value {
    let unknown = json!({"status":"unknown","changedCapabilities":[]});
    if !valid_observed(current) || (!previous.is_null() && !valid_observed(previous)) {
        return unknown;
    }
    let mut observed: Vec<&str> = rows(&current["observed"])
        .filter_map(Value::as_str)
        .collect();
    observed.sort();
    let mut result = json!({"status":"observed","changedCapabilities":[],"observedCapabilities":observed,"observedCapabilityDigest":current["digest"]});
    if previous.is_null() {
        return result;
    }
    let now: BTreeSet<_> = observed.into_iter().collect();
    let old: BTreeSet<_> = rows(&previous["observed"])
        .filter_map(Value::as_str)
        .collect();
    let mut added: Vec<_> = now.difference(&old).copied().collect();
    let mut removed: Vec<_> = old.difference(&now).copied().collect();
    let task = "capability:tasks";
    if added.contains(&task)
        || (removed.contains(&task) && (!old.contains("transport:stdio") || !task_absence))
    {
        added.retain(|s| *s != task);
        removed.retain(|s| *s != task);
        result["status"] = "unknown".into();
    } else {
        result["status"] = if added.is_empty() && removed.is_empty() {
            "unchanged"
        } else {
            "changed"
        }
        .into();
    }
    result["changedCapabilities"] = json!(added
        .into_iter()
        .map(|s| format!("added:{s}"))
        .chain(removed.into_iter().map(|s| format!("removed:{s}")))
        .collect::<Vec<_>>());
    result["baselineCapabilityDigest"] = previous["digest"].clone();
    result
}
fn valid_observed(value: &Value) -> bool {
    digest(&value["digest"])
        && value["observed"].as_array().is_some_and(|observed| {
            !observed.is_empty()
                && observed.len() <= 10
                && observed
                    .iter()
                    .all(|item| item.as_str().is_some_and(observation))
        })
}
pub(super) fn dependency_source_counts(d: &Value) -> Option<Value> {
    use std::collections::BTreeMap;
    let mut seen = BTreeMap::new();
    for row in d["rows"].as_array()? {
        let row = row.as_array()?;
        let [identity, incomplete, scope_count, kinds] = row.as_slice() else {
            return None;
        };
        let id = identity.as_u64()?;
        let kinds = kinds.as_array()?;
        if incomplete != &Value::Bool(false) || scope_count.as_u64()? != kinds.len() as u64 {
            return Some(Value::Null);
        }
        if seen
            .insert(id, kinds)
            .is_some_and(|previous| previous != kinds)
        {
            return Some(Value::Null);
        }
    }
    let mut totals = [0u64; 4];
    for kind in seen.values().flat_map(|kinds| kinds.iter()) {
        let index = match kind.as_str() {
            Some("local") => 0,
            Some("direct") => 1,
            Some("exact") => 2,
            Some("other") => 3,
            _ => return Some(Value::Null),
        };
        totals[index] += 1;
    }
    let count = totals.iter().sum::<u64>();
    if !(1..=1023).contains(&count) {
        return Some(Value::Null);
    }
    Some(json!({"local":totals[0],"direct":totals[1],"exact":totals[2],"other":totals[3]}))
}
fn receipt(t: &Value) -> (bool, Value) {
    let caps = if (t["transport"] == "stdio" && !successful(t)) || !t["capabilities"].is_array() {
        json!([])
    } else {
        t["capabilities"].clone()
    };
    let mut r = json!({"name":null,"transport":t["transport"],"protocolVersion":t["protocolVersion"],"capabilities":caps,"evidenceHash":t["evidenceHash"],"redacted":t["redacted"]==true,"timedOut":t["timed_out"]==true});
    let remote = t.get("evidenceType").unwrap_or(&json!("behavior")) == "remote";
    if remote {
        let status = t["returncode"].as_i64();
        if status.is_some() {
            r["statusCode"] = t["returncode"].clone();
        }
        let rate = &t["rateLimit"];
        let stage = text(&rate["stage"]);
        if rate.is_object()
            && (status == Some(429) && stage == "endpoint"
                || matches!(status, Some(401 | 403))
                    && matches!(stage, "resource-metadata" | "issuer-metadata"))
        {
            r["rateLimit"] = json!({"stage":stage});
            if rate["retryAfterSeconds"]
                .as_u64()
                .is_some_and(|n| n < (1u64 << 53))
            {
                r["rateLimit"]["retryAfterSeconds"] = rate["retryAfterSeconds"].clone();
            }
        }
        if matches!(status, Some(401 | 403))
            && t["timed_out"] == false
            && rate.is_null()
            && matches!(
                text(&t["authorizationMetadata"]),
                "advertised" | "resource-invalid" | "issuer-invalid" | "scope-gap" | "unverified"
            )
        {
            r["authorizationMetadata"] = t["authorizationMetadata"].clone();
        }
    } else {
        if t["returncode"]
            .as_i64()
            .is_some_and(|n| (-127..=255).contains(&n))
        {
            r["exitCode"] = t["returncode"].clone();
        }
        for (k, limit) in [
            ("capturedStdoutBytes", 256 * 1024),
            ("capturedStderrBytes", 8 * 1024 * 1024),
        ] {
            if t[k].as_u64().is_some_and(|n| n <= limit) {
                r[k] = t[k].clone();
            }
        }
        if t["discoveryComplete"].is_boolean() {
            r["discoveryComplete"] = json!(successful(t));
        }
        if successful(t) && digest(&t["toolInventorySha256"]) {
            r["toolInventorySha256"] = t["toolInventorySha256"].clone();
        }
    }
    (remote, r)
}
fn evidence_core(d: &Value, kind: &str, binding: &Value, expiry: &Value) -> Value {
    let mut e = json!({"type":kind,"producer":"plugin-scanner","scannerVersion":d["tool_version"],"rulesetVersion":d["decision"]["scoreVersion"],"sourceRevision":d["source_revision"],"packageDigest":d["package_digest"],"collectedAt":d["timestamp"],"expiresAt":expiry,"redactionState":"redacted","coverage":d["coverage"]});
    if !binding.is_null() {
        e["surfaceDigest"] = binding.clone();
    }
    e
}
fn support(entry: Option<&Value>, complete: bool, decision: &Value) -> Value {
    let Some(e) = entry else {
        return json!({"coverage":"missing","confidence":"unknown","evidenceHash":null,"collectedAt":null,"expiresAt":null});
    };
    json!({"coverage":if complete{"complete"}else{"partial"},"confidence":if complete&&decision["freshness"]=="fresh"{decision["confidence"].clone()}else{json!("low")},"evidenceHash":e["evidenceHash"],"collectedAt":e["collectedAt"],"expiresAt":e["expiresAt"]})
}
fn dimensions(d: &Value, entries: &[Value]) -> Value {
    let static_e = &entries[0];
    let behavior = entries.iter().find(|e| e["type"] == "behavior");
    let c = &d["coverage"];
    let decision = &d["decision"];
    let dim = &decision["scoreDimensions"];
    let checked = (c["completedCheckCount"].as_u64().unwrap_or(0) > 0).then_some(static_e);
    let complete = c["completedCheckCount"] == c["applicableCheckCount"]
        && c["analyzerGapCount"] == 0
        && c["incompleteIntegrationCount"] == 0;
    let provenance = dim["sourceDependencyProvenance"]["score"]
        .as_f64()
        .is_some_and(|n| n != 0.)
        || d["checked_dependencies"] == true;
    json!({"securityBehavior":support(checked,complete,decision),"packageProtocolConformance":support(checked.filter(|_|c["pointsAvailable"].as_u64().unwrap_or(0)>0),complete,decision),
      "sourceDependencyProvenance":support(provenance.then_some(static_e),false,decision),"runtimeBehavior":support(behavior,d["discovery_complete"]==true,decision),
      "maintenanceReliability":support((decision["scoreVersion"]==d["release_score_version"]).then_some(static_e),false,decision),
      "transparency":support(Some(static_e),dim["transparency"]["score"]==100,decision)})
}
pub fn project_with_absence(
    d: &Value,
    measure: impl FnOnce(&Value, &Value, &Value) -> bool,
) -> Value {
    let surfaces = &d["ecosystems"];
    let set: BTreeSet<_> = rows(surfaces).filter_map(Value::as_str).collect();
    let binding = if set.is_empty() {
        Value::Null
    } else {
        json!(hash(&json!(["scanner-surfaces.v1", set])))
    };
    let mut identity = json!({"artifactKind":if d["scope"]=="repository"{"repository"}else{"plugin"},"sourceRevision":d["source_revision"],"releaseVersion":d["release_version"],"packageDigest":d["package_digest"],"surfaces":surfaces});
    if !binding.is_null() {
        identity["surfaceDigest"] = binding.clone();
    }
    let graph = &d["graph"];
    let declared = rows(&graph["edges"])
        .filter(|e| e["type"] == "declaresDependency")
        .count() as u64;
    let counts = &d["dependency_sources"];
    let mut e = evidence_core(d, "static", &binding, &d["static_expiry"]);
    if graph["truncated"] == false
        && counts.as_object().is_some_and(|m| {
            !m.is_empty() && m.values().map(|v| v.as_u64().unwrap_or(0)).sum::<u64>() == declared
        })
    {
        e["dependencySources"] = counts.clone();
    }
    e["evidenceHash"] = json!(hash(
        &json!({"identity":identity,"evidence":e,"findings":d["decision_findings"]})
    ));
    let mut entries = vec![e];
    let (mut behavior, mut remote) = (Vec::new(), Vec::new());
    for t in rows(&d["traces"]) {
        let (is_remote, r) = receipt(t);
        if is_remote {
            remote.push(r)
        } else {
            behavior.push(r)
        }
    }
    for (kind, receipts, expiry) in [
        ("behavior", behavior, &d["behavior_expiry"]),
        ("remote", remote, &d["remote_expiry"]),
    ] {
        if receipts.is_empty() {
            continue;
        }
        let mut e = evidence_core(d, kind, &binding, expiry);
        e["receipts"] = json!(receipts);
        if kind == "behavior" {
            e["verificationPass"] = json!(d["runtime_verified"] == true);
        }
        e["evidenceHash"] = json!(hash(&e));
        entries.push(e);
    }
    let snapshot = if d["behavior_incomplete"] == true {
        Value::Null
    } else {
        snapshot(
            &d["traces"],
            &d["public_declared"],
            d["runtime_verified"] == true,
        )
    };
    let mut decision = d["decision"].clone();
    decision["eligibility"] = json!(if d["has_packages"] == true || d["scope"] == "repository" {
        "eligible"
    } else {
        "unassessed"
    });
    decision["profile"] = d["profile"].clone();
    let mut payload = json!({"schemaVersion":"universal-scan-result.v1","artifact":identity,"evidence":entries,"dimensionEvidence":dimensions(d,&entries),"decision":decision,
        "drift":drift(&snapshot,&d["previous"],measure(&snapshot,&json!(entries),&identity)),"coverage":d["coverage"],"artifactGraph":graph});
    if !snapshot.is_null() {
        payload["capabilitySnapshot"] = snapshot;
    }
    payload["resultHash"] = json!(hash(&payload));
    payload
}

pub fn project(d: &Value) -> Value {
    project_with_absence(d, |snapshot, evidence, artifact| {
        // Match the existing local authority request: static records carry
        // no task-absence proof and unrelated artifact fields are not input.
        let records = rows(evidence)
            .map(|entry| {
                if entry["type"] == "static" {
                    json!({"type":"static"})
                } else {
                    entry.clone()
                }
            })
            .collect::<Vec<_>>();
        let frame = json!({"schema":"guard.scanner-release-task-absence.v1",
            "snapshot":{"declared":snapshot["declared"],"observed":snapshot["observed"],"digest":snapshot["digest"],"stdioDiscoveryVerified":snapshot["stdioDiscoveryVerified"]},
            "evidence":records,
            "artifact":{"sourceRevision":artifact["sourceRevision"],"packageDigest":artifact["packageDigest"],"surfaceDigest":artifact["surfaceDigest"]}});
        crate::scanner_release_diff::task_absence_project(
            super::universal_hash::canonical(&frame).as_bytes(),
        )
        .ok()
        .is_some_and(|reply| reply["measured"] == true)
    })
}

pub fn dimension_projection(d: &Value) -> Option<Value> {
    let entries = d["entries"].as_array()?;
    if entries.is_empty() {
        return None;
    }
    Some(dimensions(d, entries))
}
