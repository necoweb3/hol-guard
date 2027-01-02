//! Preserve all Python code points while using the shared native redactor.
use super::{float_text, safe_json_with, PyVal};
use crate::pyjson::{
    escaped_code_points, in_surrogate_plane, parse_escaping_lone_surrogates, SURROGATE_ESCAPE,
};
use guard_command::inventory_redaction::{
    matches_sensitive_key, sanitize_serializer_string, SERIALIZER_REDACTED_VALUE,
};
fn match_view(text: &str) -> String {
    escaped_code_points(text)
        .map(|p| char::from_u32(p).unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}
fn sensitive(text: &str) -> bool {
    matches_sensitive_key(&match_view(text))
}
fn sanitize(text: &str, parent: &str, parent_sensitive: bool) -> String {
    if sanitize_serializer_string(&match_view(text), &match_view(parent), parent_sensitive)
        == SERIALIZER_REDACTED_VALUE
    {
        SERIALIZER_REDACTED_VALUE.into()
    } else {
        text.into()
    }
}
pub(super) fn parse(text: &str) -> Result<PyVal, &'static str> {
    parse_escaping_lone_surrogates(text).map_err(|_| super::ERR_INVALID)
}
fn valid_string(text: &str) -> bool {
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == SURROGATE_ESCAPE
            && !chars
                .next()
                .is_some_and(|v| v == SURROGATE_ESCAPE || in_surrogate_plane(v))
        {
            return false;
        }
    }
    true
}
fn valid_tree(value: &PyVal) -> bool {
    match value {
        PyVal::Str(v) => valid_string(v),
        PyVal::List(items) => items.iter().all(valid_tree),
        PyVal::Dict(items) => items
            .iter()
            .all(|(key, item)| valid_string(key) && valid_tree(item)),
        _ => true,
    }
}
pub(super) fn parse_encoded(text: &str) -> Result<PyVal, &'static str> {
    let value = crate::pyjson::parse_unique(text).map_err(|_| super::ERR_INVALID)?;
    if valid_tree(&value) {
        Ok(value)
    } else {
        Err(super::ERR_INVALID)
    }
}
pub(super) fn safe(value: &PyVal) -> PyVal {
    safe_json_with(value, "", false, sensitive, sanitize)
}
fn string(text: &str, out: &mut String) {
    out.push('"');
    for point in escaped_code_points(text) {
        match point {
            34 => out.push_str("\\\""),
            92 => out.push_str("\\\\"),
            8 => out.push_str("\\b"),
            12 => out.push_str("\\f"),
            10 => out.push_str("\\n"),
            13 => out.push_str("\\r"),
            9 => out.push_str("\\t"),
            0..=31 | 0xd800..=0xdfff => out.push_str(&format!("\\u{point:04x}")),
            _ => out.push(char::from_u32(point).expect("valid Unicode point")),
        }
    }
    out.push('"');
}
pub(super) fn dumps(value: &PyVal, out: &mut String) {
    match value {
        PyVal::Null => out.push_str("null"),
        PyVal::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
        PyVal::Int(v) => out.push_str(v),
        PyVal::Float(v) => out.push_str(&float_text(*v)),
        PyVal::Str(v) => string(v, out),
        PyVal::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i != 0 {
                    out.push(',')
                }
                dumps(item, out)
            }
            out.push(']');
        }
        PyVal::Dict(items) => {
            out.push('{');
            for (i, (key, item)) in items.iter().enumerate() {
                if i != 0 {
                    out.push(',')
                }
                string(key, out);
                out.push(':');
                dumps(item, out)
            }
            out.push('}');
        }
    }
}
