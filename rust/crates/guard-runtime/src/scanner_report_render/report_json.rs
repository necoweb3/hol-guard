use super::rows;
use super::{finding, text, trust};
use serde_json::{json, Value};
fn score(v: &Value, default: &Value) -> Value {
    if v.is_null() {
        default.clone()
    } else {
        v.clone()
    }
}
fn integrations(s: &Value) -> Vec<Value> {
    rows(&s["integrations"]).map(|i|json!({"name":i["name"],"status":i["status"],"message":i["message"],"findingsCount":i["findings_count"],"metadata":i["metadata"]})).collect()
}
fn render_finding(f: &Value, scope: &str, g: &Value, category: bool) -> Value {
    finding::payload(f, scope, &g[text(&f["rule_id"])], category)
}
pub fn render(d: &Value) -> Value {
    let r = &d["result"];
    let scope = text(&r["scope"]);
    let guidance = &d["guidance"];
    let verify = if d["verify_pass"].is_null() && !d["verification"].is_null() {
        d["verification"]["verify_pass"] == true
    } else {
        d["verify_pass"] != false
    };
    let raw = score(&d["raw_score"], &r["score"]);
    let effective = score(&d["effective_score"], &r["score"]);
    let packages:Vec<_>=rows(&r["packages"]).map(|p|{
        let mut package=json!({"ecosystem":p["ecosystem"],"packageKind":p["package_kind"],"rootPath":p["root_path"],"manifestPath":p["manifest_path"],"name":p["name"],"version":p["version"]});
        if p["host_format"].as_object().is_some_and(|format| !format.is_empty()){package["hostFormat"]=p["host_format"].clone();}
        package
    }).collect();
    let categories:Vec<_>=rows(&r["categories"]).map(|cat|{
        let (mut points,mut max)=(0i64,0i64);
        let checks:Vec<_>=rows(&cat["checks"]).map(|c|{
            points+=c["points"].as_i64().unwrap_or(0);max+=c["max_points"].as_i64().unwrap_or(0);
            let findings=rows(&c["findings"]).map(|f|render_finding(f,scope,guidance,false)).collect::<Vec<_>>();
            json!({"name":c["name"],"passed":c["passed"],"points":c["points"],"maxPoints":c["max_points"],"message":c["message"],"findings":findings})
        }).collect();
        json!({"name":cat["name"],"score":points,"max":max,"checks":checks})
    }).collect();
    let mut findings: Vec<_> = rows(&r["findings"]).collect();
    findings.sort_by(|a, b| super::finding::compare(a, b));
    let findings: Vec<_> = findings
        .into_iter()
        .map(|f| render_finding(f, scope, guidance, true))
        .collect();
    let mut payload = json!({"schema_version":"scan-result.v1","contributorReview":d["contributor_review"],"tool_version":d["tool_version"],
        "profile":d["profile"],"policy_pass":d["policy_pass"],"verify_pass":verify,"scope":scope,"score":r["score"],"raw_score":raw,
        "effective_score":effective,"grade":r["grade"],"ecosystems":r["ecosystems"],"packages":packages,
        "summary":{"gradeLabel":d["grade_label"],"findings":r["severity_counts"],"integrations":integrations(r)},
        "trust":trust::serialize(r),"categories":categories,"findings":findings,"timestamp":r["timestamp"],"pluginDir":r["plugin_dir"],
        "universal":d["universal"]});
    if !d["verification"].is_null() {
        payload["verification"] = d["verification_payload"].clone();
    }
    if !d["release_diff"].is_null() {
        payload["releaseDiff"] = d["release_diff"].clone();
    }
    if scope == "repository" {
        let plugins:Vec<_>=rows(&r["plugin_results"]).map(|p|{
            let n=super::nonempty(&p["plugin_name"]).unwrap_or_else(||text(&p["plugin_dir"]).rsplit('/').next().unwrap_or(""));
            json!({"name":n,"pluginDir":p["plugin_dir"],"score":p["score"],"grade":p["grade"],"trust":trust::serialize(p),"summary":{"findings":p["severity_counts"],"integrations":integrations(p)}})
        }).collect();
        payload["repository"] =
            json!({"marketplaceFile":r["marketplace_file"],"localPluginCount":plugins.len()});
        payload["plugins"] = json!(plugins);
        payload["skippedTargets"] = json!(rows(&r["skipped_targets"])
            .map(|s| json!({"name":s["name"],"reason":s["reason"],"sourcePath":s["source_path"]}))
            .collect::<Vec<_>>());
    }
    if !d["guard_coverage"].is_null() {
        payload["guardCoverage"] = d["guard_coverage"].clone();
    }
    payload
}
