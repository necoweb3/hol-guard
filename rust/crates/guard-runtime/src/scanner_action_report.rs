//! Portable scanner action report locations. Pure path projection only:
//! no filesystem reads, checkout resolution, URI lookups, or report writes.

use crate::pyjson::escaped_code_points;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

pub(crate) const COMMAND: &str = "scanner-action-report-locations";
pub(crate) const FEATURE: &str = "native-scanner-action-report-locations-v1";
pub(crate) const TYPED_FEATURE: &str = "native-scanner-action-report-locations-v2";
const TYPED_SCHEMA: &str = "guard.scanner-action-report-locations.v2";
const SCHEMA: &str = "guard.scanner-action-report-locations.v1";
const LIMIT: usize = 1024 * 1024;
const MAX_LOCATIONS: usize = 8192;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    root: Root,
    paths: Vec<Option<PathFacts>>,
    uri_prefix: Vec<String>,
    include_uri: bool,
    #[serde(default)]
    uri_windows: Option<bool>,
}

#[derive(Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
enum Reply {
    Locations {
        schema: &'static str,
        locations: Vec<RenderedLocation>,
    },
    Limit {
        schema: &'static str,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PathFacts {
    parts: Vec<String>,
    folded: Option<Vec<String>>,
    absolute: bool,
    windows_anchored: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Root {
    parts: Vec<String>,
    folded: Option<Vec<String>>,
    absolute: bool,
}

fn comparison<'a>(parts: &'a [String], folded: Option<&'a [String]>) -> Option<&'a [String]> {
    match folded {
        Some(folded) if folded.len() == parts.len() => Some(folded),
        Some(_) => None,
        None => Some(parts),
    }
}

/// The platform adapter supplies normalized lexical components (including an
/// anchor, if any). Rust decides whether to disclose a checkout-relative path.
fn location(root: &Root, path: &PathFacts) -> Option<String> {
    let parts = if path.absolute {
        if !root.absolute || root.folded.is_some() != path.folded.is_some() {
            return None;
        }
        let root_parts = comparison(&root.parts, root.folded.as_deref())?;
        let path_parts = comparison(&path.parts, path.folded.as_deref())?;
        if !path_parts.starts_with(root_parts) {
            return None;
        }
        &path.parts[root.parts.len()..]
    } else {
        if path.windows_anchored {
            return None;
        }
        &path.parts[..]
    };
    if parts.iter().any(|part| part == "..") {
        return None;
    }
    if parts.is_empty() {
        Some(".".into())
    } else {
        Some(parts.join("/"))
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct RenderedLocation {
    relative: Option<String>,
    uri: Option<String>,
}

fn sarif_uri(relative: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(relative.len());
    for byte in relative.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX[usize::from(byte & 15)]));
        }
    }
    encoded
}

fn typed_uri(relative: &str) -> Option<String> {
    let mut bytes = Vec::new();
    for point in escaped_code_points(relative) {
        if let Some(c) = char::from_u32(point) {
            let mut buf = [0; 4];
            bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        } else if (0xdc80..=0xdcff).contains(&point) {
            bytes.push((point - 0xdc00) as u8);
        } else {
            return None; // urllib.quote(errors="surrogateescape") cannot encode this code unit.
        }
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(bytes.len());
    for byte in bytes {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX[usize::from(byte & 15)]));
        }
    }
    Some(encoded)
}

fn projected(
    root: &Root,
    path: Option<&PathFacts>,
    prefix: &[String],
    include_uri: bool,
) -> RenderedLocation {
    let relative = path.and_then(|facts| location(root, facts));
    let uri = relative.as_deref().filter(|_| include_uri).map(|value| {
        let scoped = if prefix.is_empty() {
            value.to_owned()
        } else if value == "." {
            prefix.join("/")
        } else {
            format!("{}/{}", prefix.join("/"), value)
        };
        sarif_uri(&scoped)
    });
    RenderedLocation { relative, uri }
}

pub(crate) fn run(input: &[u8]) -> Result<Vec<u8>, String> {
    let limit = || {
        serde_json::to_vec(&Reply::Limit { schema: SCHEMA })
            .map_err(|_| "scanner_action_report_encode".to_owned())
    };
    if input.len() > LIMIT {
        return limit();
    }
    let request: Request = serde_json::from_slice(input)
        .map_err(|_| "scanner_action_report_request_invalid".to_owned())?;
    let typed = request.schema == TYPED_SCHEMA;
    if (request.schema != SCHEMA && !typed) || (typed != request.uri_windows.is_some()) {
        return Err("scanner_action_report_request_invalid".to_owned());
    }
    if request.paths.len() > MAX_LOCATIONS {
        return limit();
    }
    let prefix_weight: usize = request.uri_prefix.iter().map(|part| part.len() + 1).sum();
    if request.include_uri && prefix_weight.saturating_mul(request.paths.len()) > LIMIT / 3 {
        return limit();
    }
    if typed {
        if request.uri_prefix.iter().any(|part| part == "..") {
            return Err("scanner_action_report_request_invalid".into());
        }
        let locations = request.paths.iter().map(|item| {
            let relative = item.as_ref().and_then(|facts|location(&request.root,facts)).map(|value| if request.root.folded.is_some() && escaped_code_points(&value).nth(1)==Some(u32::from(':')) {format!("./{value}")} else {value});
            let uri = relative.as_ref().filter(|_|request.include_uri).and_then(|value|{
                let scoped = if request.uri_prefix.is_empty(){if request.uri_windows == Some(true) {value.to_owned()} else {value.strip_prefix("./").unwrap_or(value).to_owned()}}else if value=="."{request.uri_prefix.join("/")}else{format!("{}/{}",request.uri_prefix.join("/"),value.strip_prefix("./").unwrap_or(value))};
                typed_uri(&scoped)
            });
            json!({"relative":relative.map(|value|escaped_code_points(&value).collect::<Vec<_>>()),"uri":uri})
        }).collect::<Vec<_>>();
        let result = json!({"schema":TYPED_SCHEMA,"result":"locations","locations":locations,
            "request_sha256":format!("{:x}",Sha256::digest(input))});
        let bytes =
            serde_json::to_vec(&result).map_err(|_| "scanner_action_report_encode".to_owned())?;
        if bytes.len() > LIMIT {
            return limit();
        }
        return Ok(bytes);
    }
    let locations = request
        .paths
        .iter()
        .map(|item| {
            projected(
                &request.root,
                item.as_ref(),
                &request.uri_prefix,
                request.include_uri,
            )
        })
        .collect();
    let bytes = serde_json::to_vec(&Reply::Locations {
        schema: SCHEMA,
        locations,
    })
    .map_err(|_| "scanner_action_report_encode".to_owned())?;
    if bytes.len() > LIMIT {
        return limit();
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(parts: &[&str], absolute: bool, windows_anchored: bool) -> PathFacts {
        PathFacts {
            parts: parts.iter().map(|part| (*part).into()).collect(),
            folded: None,
            absolute,
            windows_anchored,
        }
    }

    #[test]
    fn output_never_discloses_a_foreign_anchor_or_relative_parent() {
        let root = Root {
            parts: vec!["/".into(), "project".into()],
            absolute: true,
            folded: None,
        };
        assert_eq!(
            location(&root, &facts(&["/", "project", "docs"], true, true)),
            Some("docs".into())
        );
        assert_eq!(
            location(&root, &facts(&["/", "project"], true, true)),
            Some(".".into())
        );
        assert_eq!(
            location(&root, &facts(&["/", "elsewhere"], true, true)),
            None
        );
        assert_eq!(
            location(&root, &facts(&["docs", "..", "example"], false, false)),
            None
        );
        assert_eq!(
            location(&root, &facts(&["C:", "outside"], false, true)),
            None
        );
    }

    #[test]
    fn windows_scope_matches_case_without_rewriting_output_components() {
        let root = Root {
            parts: vec!["C:\\".into(), "Project".into()],
            absolute: true,
            folded: Some(vec!["c:\\".into(), "project".into()]),
        };
        let mut path = facts(&["c:\\", "PROJECT", "Guide é.txt"], true, true);
        path.folded = Some(vec!["c:\\".into(), "project".into(), "guide é.txt".into()]);
        assert_eq!(
            projected(&root, Some(&path), &["release data".into()], true),
            RenderedLocation {
                relative: Some("Guide é.txt".into()),
                uri: Some("release%20data/Guide%20%C3%A9.txt".into())
            }
        );
        assert_eq!(
            sarif_uri("docs/sample #%;.md"),
            "docs/sample%20%23%25%3B.md"
        );
    }
    #[test]
    fn typed_locations_bind_surrogateescape_and_windows_dot_path() {
        let marker = crate::pyjson::SURROGATE_ESCAPE;
        let encoded = format!("byte-{marker}{}", char::from_u32(0xf0000 + 0x4ff).unwrap());
        let request = json!({
            "schema":TYPED_SCHEMA,
            "root":{"parts":["C:\\","root"],"absolute":true,"folded":["c:\\","root"]},
            "paths":[{"parts":[encoded],"folded":[encoded],"absolute":false,"windows_anchored":false},
                      {"parts":["C:relative"],"folded":["c:relative"],"absolute":false,"windows_anchored":false}],
            "uri_prefix":[],"include_uri":true,"uri_windows":true
        });
        let raw = serde_json::to_vec(&request).unwrap();
        let result: serde_json::Value = serde_json::from_slice(&run(&raw).unwrap()).unwrap();
        assert_eq!(
            result["request_sha256"],
            format!("{:x}", Sha256::digest(&raw))
        );
        assert_eq!(result["locations"][0]["uri"], "byte-%FF");
        assert_eq!(result["locations"][1]["uri"], "./C%3Arelative");
        let mut invalid = request;
        invalid["schema"] = json!(SCHEMA);
        assert!(run(&serde_json::to_vec(&invalid).unwrap()).is_err());
    }
}
