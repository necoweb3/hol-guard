use super::rows;
use serde_json::{json, Value};
pub fn serialize(d: &Value) -> Value {
    let r = &d["trust_report"];
    if r.is_null() {
        return json!({"total":0.0,"execution":{"includeExternal":false,"computedAt":d["timestamp"]},"domains":[]});
    }
    let domains:Vec<_>=rows(&r["domains"]).map(|domain|{
        let adapters:Vec<_>=rows(&domain["adapters"]).map(|a|{
            let components:Vec<_>=rows(&a["components"]).map(|c|json!({"key":c["key"],"score":c["score"],"rationale":c["rationale"],"evidence":c["evidence"]})).collect();
            json!({"id":a["adapter_id"],"label":a["label"],"weight":a["weight"],"contributionMode":a["contribution_mode"],"applicable":a["applicable"],"emitted":a["emitted"],"includedInDenominator":a["included_in_denominator"],"score":a["score"],"components":components})
        }).collect();
        json!({"domain":domain["domain"],"label":domain["label"],"score":domain["score"],"spec":{"id":domain["spec_id"],"version":domain["spec_version"],"path":domain["spec_path"],"derivedFrom":domain["derived_from"]},"profile":{"id":domain["profile_id"],"version":domain["profile_version"]},"adapters":adapters})
    }).collect();
    json!({"total":r["total"],"execution":{"includeExternal":r["include_external"],"computedAt":r["computed_at"]},"domains":domains})
}
