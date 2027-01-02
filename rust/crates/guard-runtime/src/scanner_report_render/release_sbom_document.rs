//! Canonical CycloneDX fragments from already-selected, public component facts.
//! No dependency manifests, credentials, raw commands, or filesystem access.
use serde_json::{json, Value};
use sha1::{Digest, Sha1};

fn indent(value: &Value, depth: usize) -> String {
    let mut bytes = Vec::new();
    crate::runtime_cli::plugin_release_evidence::pretty(value, depth, &mut bytes);
    String::from_utf8(bytes).expect("ASCII JSON")
}
fn uuid_name(repository: &str, commit: &str) -> Option<String> {
    let mut sha = Sha1::new();
    sha.update([
        0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30,
        0xc8,
    ]);
    let name = format!("https://github.com/{repository}/commit/{commit}");
    for cp in crate::pyjson::escaped_code_points(&name) {
        let mut buf = [0; 4];
        sha.update(char::from_u32(cp)?.encode_utf8(&mut buf).as_bytes());
    }
    let mut bytes = sha.finalize();
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let h = hex::encode(&bytes[..16]);
    Some(format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}
fn header(d: &Value) -> Option<Value> {
    let repo = d["repository"].as_str()?;
    let commit = d["commit_sha"].as_str()?;
    let guard = d["guard_version"].as_str()?;
    let name = d["plugin_name"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or(repo);
    let mut subject = json!({"type":"application","bom-ref":"plugin","name":name});
    if let Some(version) = d["plugin_version"].as_str().filter(|s| !s.is_empty()) {
        subject["version"] = json!(version);
    }
    let metadata = json!({"tools":{"components":[{"type":"application","name":"hol-guard","version":guard}]},"component":subject});
    Some(json!({
        "opening":"{\n  \"bomFormat\": \"CycloneDX\",\n  \"components\": [\n",
        "middle":"\n  ],\n  \"dependencies\": [\n    {\n      \"dependsOn\": [\n",
        "separator":",\n",
        "tail":format!("\n      ],\n      \"ref\": \"plugin\"\n    }}\n  ],\n  \"metadata\": {},\n  \"serialNumber\": \"{}\",\n  \"specVersion\": \"1.6\",\n  \"version\": 1\n}}\n",indent(&metadata,1),uuid_name(repo,commit)?)
    }))
}
fn components(d: &Value) -> Option<Value> {
    let rows = d["components"].as_array()?;
    if rows.is_empty() || rows.len() > 2048 {
        return None;
    }
    let mut found = Vec::new();
    let mut refs = Vec::new();
    for row in rows {
        let name = row["name"].as_str()?;
        let purl = row["purl"].as_str()?;
        let scope = row["scope"].as_str()?;
        let source = row["source"].as_str()?;
        if !matches!(scope, "required" | "optional") {
            return None;
        }
        let mut value = json!({"type":"library","bom-ref":purl,"name":name,"purl":purl,"scope":scope,"properties":[{"name":"hol:source","value":source}]});
        if let Some(version) = row["version"].as_str().filter(|s| !s.is_empty()) {
            value["version"] = json!(version);
        }
        if let Some(digest) = row["sha512"].as_str().filter(|s| !s.is_empty()) {
            value["hashes"] = json!([{"alg":"SHA-512","content":digest}]);
        }
        found.push(format!("    {}", indent(&value, 2)));
        refs.push(format!("        {}", indent(&json!(purl), 4)));
    }
    Some(json!({"components":found.join(",\n"),"references":refs.join(",\n"),"count":rows.len()}))
}
pub(super) fn project(d: &Value) -> Option<Value> {
    match d["phase"].as_str()? {
        "header" => header(d),
        "components" => components(d),
        _ => None,
    }
}
