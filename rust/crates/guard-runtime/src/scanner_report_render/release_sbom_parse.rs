//! Project only public component facts from scoped, locally read lockfile
//! candidates or launcher specs. No IO, networking, or dependency resolution.
use base64::{
    alphabet,
    engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig},
    Engine,
};
use regex::Regex;
use serde_json::{json, Value};
use std::io::Read;
use std::sync::LazyLock;

const MAX_TEXT: usize = 214;
static PYPI_SEPARATORS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[-_.]+").unwrap());
static REQUIREMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([A-Za-z0-9][A-Za-z0-9._-]*)[\s\x1c-\x1f]*(?:\[[^\]]*\])?[\s\x1c-\x1f]*===?[\s\x1c-\x1f]*([A-Za-z0-9][A-Za-z0-9._+!-]*)[\s\x1c-\x1f]*(?:(?:[;#\\]|--).*)?$").unwrap()
});
static LAUNCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^((?:@[^@/\s\x1c-\x1f]+/)?[^@=<>!~\s\x1c-\x1f\[]+)(?:\[[^\]]*\])?(?:(@|==)(.+)|[<>!~=].*)?\n?$").unwrap()
});
static NPM_EXACT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$").unwrap()
});
static PYPI_EXACT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d[0-9A-Za-z._+!-]*$").unwrap());

fn pypi_name(name: &str) -> String {
    PYPI_SEPARATORS.replace_all(name, "-").to_lowercase()
}
fn public(v: &Value, minor: u64) -> Option<&str> {
    let s = v.as_str()?;
    let mut n = 0;
    for point in crate::pyjson::escaped_code_points(s) {
        n += 1;
        if n > MAX_TEXT || !super::release_printable::printable(point, minor) {
            return None;
        }
    }
    (n > 0).then_some(s)
}
fn sha512(value: &Value) -> Option<String> {
    let entry = value
        .as_str()?
        .split(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
        .find_map(|s| s.strip_prefix("sha512-"))?;
    let bytes = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    )
    .decode(entry)
    .ok()?;
    (bytes.len() == 64).then(|| hex::encode(bytes))
}
fn npm(row: &Value, minor: u64) -> Option<Value> {
    let e = &row["entry"];
    if e["dev"] == true || e["link"] == true {
        return None;
    }
    let name = public(&row["name"], minor)?;
    let version = public(&e["version"], minor)?;
    Some(
        json!({"ecosystem":"npm","name":name,"version":version,"scope":if e["optional"]==true||e["devOptional"]==true{"optional"}else{"required"},"sha512":sha512(&e["integrity"]),"source":"package-lock.json","vcs_url":null}),
    )
}
fn uv(row: &Value, minor: u64) -> Option<Value> {
    if ["editable", "virtual", "directory", "path"]
        .iter()
        .any(|key| row["source"].get(key).is_some())
    {
        return None;
    }
    let name = public(&row["name"], minor)?;
    let version = public(&row["version"], minor)?;
    Some(
        json!({"ecosystem":"pypi","name":pypi_name(name),"version":version,"scope":"required","sha512":null,"source":"uv.lock","vcs_url":public(&row["source"]["git"], minor).map(|s|format!("git+{s}"))}),
    )
}
fn requirement_text(row: &Value) -> Option<std::borrow::Cow<'_, str>> {
    const MAX_LINE: usize = 32 * 1024 * 1024;
    if let Some(line) = row["line"].as_str() {
        return Some(std::borrow::Cow::Borrowed(line));
    }
    let compressed = base64::engine::general_purpose::STANDARD
        .decode(row["line_zlib"].as_str()?)
        .ok()?;
    let mut inflated = Vec::new();
    flate2::read::ZlibDecoder::new(compressed.as_slice())
        .take((MAX_LINE + 1) as u64)
        .read_to_end(&mut inflated)
        .ok()?;
    if inflated.len() > MAX_LINE {
        return None;
    }
    String::from_utf8(inflated)
        .ok()
        .map(std::borrow::Cow::Owned)
}

fn requirements(row: &Value, input: &str) -> Option<Value> {
    let line =
        input.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c));
    if line.is_empty() || line.starts_with(['#', '-']) {
        return None;
    }
    let m = REQUIREMENT.captures(line)?;
    let (name, version) = (m.get(1)?.as_str(), m.get(2)?.as_str());
    if name.len() > MAX_TEXT || version.len() > MAX_TEXT {
        return None;
    }
    Some(
        json!({"ecosystem":"pypi","name":pypi_name(name),"version":version,"scope":"required","sha512":null,"source":row["source"],"vcs_url":null}),
    )
}
fn launcher(row: &Value, _minor: u64) -> Option<Value> {
    let cmd = row["command"].as_str()?.to_lowercase();
    let cmd = cmd.strip_suffix(".cmd").unwrap_or(&cmd);
    let cmd = cmd.strip_suffix(".exe").unwrap_or(cmd);
    let npm = matches!(cmd, "npx" | "bunx" | "pnpx");
    if !npm && cmd != "uvx" {
        return None;
    }
    let m = LAUNCH.captures(row["package"].as_str()?)?;
    let name = m.get(1)?.as_str();
    let op = m.get(2).map(|m| m.as_str());
    let exact = if npm { &NPM_EXACT } else { &PYPI_EXACT };
    let spec = m
        .get(3)
        .map(|m| m.as_str())
        .filter(|s| (op == Some("@") || !npm) && exact.is_match(s));
    let (name, version) = if npm {
        (
            name.to_owned(),
            spec.map(|s| s.strip_prefix('v').unwrap_or(s)),
        )
    } else {
        (pypi_name(name), spec)
    };
    Some(
        json!({"ecosystem":if npm{"npm"}else{"pypi"},"name":name,"version":version,"scope":"required","sha512":null,"source":"mcp-launcher","vcs_url":null}),
    )
}
pub(super) fn project(d: &Value) -> Option<Value> {
    let kind = d["kind"].as_str()?;
    let rows = d["rows"].as_array()?;
    let minor = d["python_minor"]
        .as_u64()
        .filter(|v| (10..=15).contains(v))?;
    if rows.len() > 4096 {
        return None;
    }
    if kind == "requirements" {
        let mut components = Vec::new();
        for row in rows {
            let input = requirement_text(row)?;
            if let Some(component) = requirements(row, &input) {
                components.push(component);
            }
        }
        return Some(json!(components));
    }
    let f = match kind {
        "npm" => npm,
        "uv" => uv,
        "launcher" => launcher,
        _ => return None,
    };
    Some(json!(rows
        .iter()
        .filter_map(|row| f(row, minor))
        .collect::<Vec<_>>()))
}

#[test]
fn oversized_requirements_line_is_parsed_from_lossless_bounded_frame() {
    use flate2::{write::ZlibEncoder, Compression};
    use std::io::Write;
    let line = format!("weather==1.2.3 # {}", "synthetic note ".repeat(100_000));
    let mut deflate = ZlibEncoder::new(Vec::new(), Compression::default());
    deflate.write_all(line.as_bytes()).unwrap();
    let encoded = base64::engine::general_purpose::STANDARD.encode(deflate.finish().unwrap());
    let input = json!({"kind":"requirements","python_minor":12,"rows":[{"line_zlib":encoded,"source":"requirements.txt"}]});
    let rows = project(&input).unwrap();
    assert_eq!(rows[0]["name"], "weather");
    assert_eq!(rows[0]["version"], "1.2.3");
    let invalid = json!({"kind":"requirements","python_minor":12,"rows":[{"line_zlib":"not valid","source":"requirements.txt"}]});
    assert!(project(&invalid).is_none());
}

#[test]
fn unicode17_release_sbom_admits_public_ascii_and_new_codepoint() {
    assert_eq!(public(&json!("sample"), 15), Some("sample"));
    // U+088F became assigned in Unicode 17; preserve the exact printable classification.
    assert!(!super::release_printable::printable(0x088f, 14));
    assert!(super::release_printable::printable(0x088f, 15));
}
