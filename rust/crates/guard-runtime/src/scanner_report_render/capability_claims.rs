use super::{
    capability_scalar::{
        command_category, safe_scalar, space, trim, SECRET_KEY, SECRET_VALUE, URL_KEY,
    },
    pyjson::{escaped_code_points, PyVal},
    surface,
};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, sync::LazyLock};

const OPAQUE_KEY: &str = "\u{f0800}\0key:";
const OPAQUE_SCALAR: &str = "\u{f0800}\0scalar";
fn opaque_key(key: &str) -> bool {
    key.starts_with(OPAQUE_KEY)
}
const MAX_NODES: usize = 4096;
const MAX_CLAIMS: usize = 512;
static PROMPT_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9_.-]{1,128}\z").unwrap());
const CATEGORIES: &[(&str, &[&str])] = &[
    (
        "tools",
        &["tools", "tool", "tool_names", "toolNames", "allowed-tools"],
    ),
    (
        "resources",
        &[
            "resources",
            "resource",
            "resource_templates",
            "resourceTemplates",
        ],
    ),
    ("prompts", &["prompts", "prompt"]),
    ("tasks", &["tasks", "task"]),
    ("hooks", &["hooks", "hook"]),
    ("commands", &["commands", "command", "entrypoint", "bin"]),
    (
        "subprocesses",
        &["subprocesses", "processes", "exec", "execution", "runtime"],
    ),
    (
        "file_paths",
        &["files", "paths", "file_access", "filesystem", "mounts"],
    ),
    (
        "environment_keys",
        &[
            "env",
            "environment",
            "env_vars",
            "envVars",
            "environmentVariables",
        ],
    ),
    (
        "network_destinations",
        &["url", "urls", "endpoint", "endpoints", "remotes", "servers"],
    ),
    (
        "account_scopes",
        &[
            "scopes",
            "oauth_scopes",
            "oauthScopes",
            "account_scopes",
            "permissions",
        ],
    ),
    (
        "side_effects",
        &[
            "sideEffects",
            "side_effects",
            "read",
            "reads",
            "write",
            "writes",
        ],
    ),
];
fn operation(key: &str) -> Option<&'static str> {
    match key {
        "read" | "reads" => Some("read"),
        "write" | "writes" => Some("write"),
        _ => None,
    }
}
#[path = "capability_values.rs"]
mod capability_values;
#[cfg(test)]
use capability_values::REPEAT;
use capability_values::{container, get, list_values, mapping, repeated, string};
fn sha_surrogatepass(text: &str) -> String {
    let mut hasher = Sha256::new();
    for cp in escaped_code_points(text) {
        if let Some(c) = char::from_u32(cp) {
            let mut buf = [0; 4];
            hasher.update(c.encode_utf8(&mut buf).as_bytes())
        } else {
            hasher.update([
                0xe0 | (cp >> 12) as u8,
                0x80 | ((cp >> 6) & 63) as u8,
                0x80 | (cp & 63) as u8,
            ]);
        }
    }
    format!("{:x}", hasher.finalize())
}
fn split_tool_list(text: &str) -> Vec<PyVal> {
    let mut result = Vec::new();
    let mut start = 0;
    let chars = text.char_indices().collect::<Vec<_>>();
    let mut i = 0;
    while i < chars.len() {
        if !space(chars[i].1) && chars[i].1 != ',' {
            i += 1;
            continue;
        }
        let split = chars[i].0;
        while i < chars.len() && (space(chars[i].1) || chars[i].1 == ',') {
            i += 1
        }
        let end = chars.get(i).map_or(text.len(), |x| x.0);
        if text[end..].chars().find(|c| matches!(c, '(' | ')')) == Some(')') {
            continue;
        }
        if start < split {
            result.push(string(&text[start..split]));
        }
        start = end;
    }
    if start < text.len() {
        result.push(string(&text[start..]));
    }
    result
}
struct State {
    nodes: usize,
    values: BTreeSet<String>,
}
impl State {
    fn insert(&mut self, prefix: &str, s: &str) {
        self.values.insert(format!("{prefix}:{s}"));
    }
    fn add(&mut self, category: &str, value: &PyVal, key: &str, depth: usize) {
        self.nodes += 1;
        if depth >= 8 || self.nodes > MAX_NODES {
            return;
        }
        if let Some((count, item)) = repeated(value) {
            // Preserve the same traversal order and shared Rust node budget.
            for _ in 0..count {
                if self.nodes >= MAX_NODES {
                    break;
                }
                self.add(category, item, key, depth + 1);
            }
            return;
        }
        if category == "side_effects" {
            if let Some(op) = operation(key) {
                if value == &PyVal::Bool(true) {
                    self.insert("side_effects", op);
                } else if let Some(v) = value.as_str().filter(|v| {
                    !trim(v).is_empty() && caseless::default_case_fold_str(trim(v)) != "false"
                }) {
                    self.insert("side_effects", op);
                    if !SECRET_VALUE.is_match(v) && !SECRET_KEY.is_match(v) {
                        self.insert("file_paths", &format!("{op}:{}", sha_surrogatepass(v)));
                    }
                } else if let Some(entries) = value
                    .as_dict()
                    .filter(|_| get(value, "enabled") != &PyVal::Bool(false))
                {
                    for (name, enabled) in entries {
                        if self.nodes >= MAX_NODES {
                            break;
                        }
                        if opaque_key(name) || matches!(enabled, PyVal::Bool(false) | PyVal::Null) {
                            self.nodes += 1;
                            continue;
                        }
                        if enabled == &PyVal::Bool(true) && name != "enabled" {
                            self.add(category, &string(name), key, depth + 1)
                        } else {
                            self.add(category, enabled, key, depth + 1)
                        }
                    }
                } else if let Some(items) = value.as_list() {
                    for item in items {
                        if self.nodes >= MAX_NODES {
                            break;
                        }
                        self.add(category, item, key, depth + 1)
                    }
                }
                return;
            }
            if let Some(op) = value.as_str().and_then(operation) {
                self.insert("side_effects", op);
                return;
            }
        }
        if matches!(
            caseless::default_case_fold_str(category).as_str(),
            "prompt" | "prompts" | "prompt_name"
        ) {
            if value.as_dict().is_some() {
                if let Some(name) = get(value, "name")
                    .as_str()
                    .filter(|n| PROMPT_NAME.is_match(n) && !SECRET_VALUE.is_match(n))
                {
                    self.insert("prompt_name", name)
                }
                return;
            }
            if value.as_list().is_none() {
                return;
            }
        }
        if let Some(entries) = value.as_dict() {
            if category == "network_destinations" {
                if get(value, "name")
                    .as_str()
                    .is_some_and(|n| SECRET_KEY.is_match(n))
                {
                    return;
                }
                for (k, v) in entries {
                    if !opaque_key(k) && URL_KEY.is_match(k) {
                        self.add(category, v, k, depth + 1)
                    }
                }
                return;
            }
            for (k, v) in entries {
                if opaque_key(k) || k.is_empty() || SECRET_KEY.is_match(k) {
                    continue;
                }
                if matches!(category, "side_effects" | "account_scopes") && v == &PyVal::Bool(false)
                {
                    continue;
                }
                if category == "side_effects" && operation(k).is_some() {
                    self.add(category, v, k, depth + 1);
                    continue;
                }
                if command_category(category)
                    && matches!(
                        k.as_str(),
                        "args"
                            | "env"
                            | "environment"
                            | "headers"
                            | "options"
                            | "parameters"
                            | "value"
                    )
                {
                    continue;
                }
                if matches!(k.as_str(), "name" | "id" | "key") {
                    self.add(category, v, category, depth + 1)
                } else {
                    self.add(category, &string(k), k, depth + 1)
                }
                if category != "environment_keys" && container(v) {
                    self.add(category, v, k, depth + 1)
                }
            }
            return;
        }
        if let Some(items) = value.as_list() {
            for item in items {
                if self.nodes >= MAX_NODES {
                    break;
                }
                self.add(category, item, key, depth + 1)
            }
            return;
        }
        if let Some(safe) = safe_scalar(value, key, category) {
            self.insert(category, &safe)
        }
    }
    fn extract(&mut self, manifest: &PyVal, depth: usize) {
        if self.nodes >= MAX_NODES {
            return;
        }
        self.nodes += 1;
        for (category, keys) in CATEGORIES {
            for key in *keys {
                if self.nodes >= MAX_NODES {
                    return;
                }
                if let Some(raw) = manifest.get(key) {
                    if *key == "allowed-tools" {
                        if let Some(text) = raw.as_str() {
                            self.add(category, &PyVal::List(split_tool_list(text)), key, 0);
                            continue;
                        }
                    }
                    self.add(category, raw, key, 0)
                }
            }
        }
        if let Some(capabilities) = mapping(get(manifest, "capabilities")) {
            for (name, value) in capabilities {
                if self.nodes >= MAX_NODES {
                    return;
                }
                self.nodes += 1;
                if opaque_key(name) || name.is_empty() || SECRET_KEY.is_match(name) {
                    continue;
                }
                if operation(name).is_some()
                    || matches!(name.as_str(), "sideEffects" | "side_effects")
                {
                    self.add("side_effects", value, name, 1);
                    continue;
                }
                if let Some(safe) =
                    safe_scalar(&string(name), "capability", "capability").filter(|s| {
                        !matches!(
                            s.as_str(),
                            "portable_hook_execution" | "portable_hook_input"
                        )
                    })
                {
                    self.insert("capability", &safe);
                    if container(value) {
                        self.add(&safe, value, &safe, 1)
                    }
                }
            }
        }
        if depth >= 2 {
            return;
        }
        for nested_key in ["mcpServers", "servers", "packages", "remotes"] {
            if self.nodes >= MAX_NODES {
                return;
            }
            let nested = get(manifest, nested_key);
            if let Some(entries) = mapping(nested) {
                for (name, decl) in entries {
                    if self.nodes >= MAX_NODES {
                        return;
                    }
                    self.nodes += 1;
                    if !opaque_key(name) && !name.is_empty() && !SECRET_KEY.is_match(name) {
                        if let Some(safe) = safe_scalar(&string(name), "integration", "integration")
                        {
                            self.insert("integration", &safe);
                            if matches!(nested_key, "mcpServers" | "servers")
                                && mapping(decl).is_some()
                            {
                                let decl = launch_fields(decl);
                                if let Some(id) = surface::launcher_identity(&safe, &decl) {
                                    self.insert("launch_package", &id)
                                }
                                if let Some(id) = surface::server_binding(&safe, &decl) {
                                    self.insert("launch_target", &id)
                                }
                            }
                        }
                    }
                    if mapping(decl).is_some() {
                        if nested_key == "mcpServers" && get(decl, "httpUrl").as_str().is_some() {
                            self.add("network_destinations", get(decl, "httpUrl"), "httpUrl", 0)
                        }
                        self.extract(decl, depth + 1)
                    }
                }
            } else if let Some(items) = list_values(nested) {
                for decl in items {
                    if self.nodes >= MAX_NODES {
                        return;
                    }
                    self.nodes += 1;
                    if mapping(decl).is_some() {
                        if nested_key == "packages" {
                            if let Some(id) =
                                surface::registry_launch_identity(&launch_fields(decl))
                            {
                                self.insert("launch_registry", &id)
                            }
                        }
                        self.extract(decl, depth + 1)
                    }
                }
            }
        }
        if let Some(entries) = manifest.as_dict() {
            for (key, value) in entries {
                if !opaque_key(key)
                    && key.to_lowercase().ends_with("tools")
                    && !CATEGORIES[0].1.contains(&key.as_str())
                {
                    self.add("tools", value, key, 0)
                }
            }
        }
    }
}
fn launch_fields(d: &PyVal) -> Value {
    let mut obj = serde_json::Map::new();
    for key in [
        "command",
        "httpUrl",
        "url",
        "endpoint",
        "registryType",
        "identifier",
        "version",
    ] {
        if let Some(value) = get(d, key).as_str() {
            obj.insert(key.into(), json!(value));
        }
    }
    if let Some(args) = list_values(get(d, "args")) {
        obj.insert(
            "args".into(),
            json!(args.take(32).map(|v| v.as_str()).collect::<Vec<_>>()),
        );
    }
    Value::Object(obj)
}
fn limit(values: BTreeSet<String>) -> Vec<String> {
    let mut values = values
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    if values.len() > MAX_CLAIMS {
        values.sort_by(|a, b| {
            a.starts_with("file_paths:")
                .cmp(&b.starts_with("file_paths:"))
                .then_with(|| escaped_code_points(a).cmp(escaped_code_points(b)))
        });
        values.truncate(MAX_CLAIMS)
    }
    values.sort_by(|a, b| escaped_code_points(a).cmp(escaped_code_points(b)));
    values
}
impl State {
    fn new() -> Self {
        Self {
            nodes: 0,
            values: BTreeSet::new(),
        }
    }
    fn stopped(&self) -> bool {
        self.nodes >= MAX_NODES
            || self
                .values
                .iter()
                .filter(|s| !s.starts_with("file_paths:"))
                .count()
                >= MAX_CLAIMS
    }
    fn package(&mut self, package: &PyVal) {
        for value in get(package, "portable_hook_capabilities")
            .as_list()
            .into_iter()
            .flatten()
            .filter_map(PyVal::as_str)
        {
            self.values.insert(value.to_owned());
        }
        if let Some(components) = get(package, "components").as_dict() {
            for (key, items) in components {
                for name in items.as_list().into_iter().flatten() {
                    if let Some(safe) = safe_scalar(name, key, key) {
                        self.insert("component", &format!("{key}:{safe}"));
                    }
                }
            }
        }
        for manifest in std::iter::once(get(package, "raw_manifest")).chain(
            get(package, "component_manifests")
                .as_list()
                .into_iter()
                .flatten(),
        ) {
            self.extract(manifest, 0);
            if self.nodes >= MAX_NODES {
                break;
            }
        }
    }
}
#[path = "capability_page.rs"]
mod page;
pub use page::{project_page, skill_measured_tools};
