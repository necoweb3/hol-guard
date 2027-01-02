//! Public release-surface facts. Never copy raw launcher args or header values.
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, sync::LazyLock};

static CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[.@/=])(?:gh[pousr]_|github_pat_|npm_|sk[-_]|xox[baprs]-)").unwrap()
});
static IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[a-zA-Z0-9_][a-zA-Z0-9_.+-]{0,199}\z").unwrap());
static PACKAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A(?:@[a-z0-9][a-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*(?:(?:@|==)[A-Za-z0-9._+~^-]+)?\z").unwrap()
});
static SCRIPT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A(?:\./)?(?:[a-zA-Z0-9_][a-zA-Z0-9_.-]*/)*[a-zA-Z0-9_][a-zA-Z0-9_.-]*\z").unwrap()
});
static DNS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z").unwrap());
static ENV: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[A-Za-z_][A-Za-z0-9_]{0,127}\z").unwrap());
static TEMPLATE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}").unwrap());
fn permitted(s: &str, re: &Regex) -> bool {
    re.is_match(s) && !CREDENTIAL.is_match(s)
}
fn within(s: &str, n: usize) -> bool {
    s.chars().count() <= n
}
fn python_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}
fn trim(s: &str) -> &str {
    s.trim_matches(python_space)
}
fn command_name(raw: &str) -> Option<&str> {
    let windows = raw.contains('\\');
    let sep = |c| c == '/' || (windows && c == '\\');
    let mut names = raw
        .split(sep)
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>();
    if windows {
        let first = raw.chars().take(2).all(sep) && raw.chars().count() >= 2;
        if first && names.len() <= 2 {
            return None;
        }
        if names.first().is_some_and(|s| {
            s.len() == 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':'
        }) {
            names.remove(0);
        } else if let Some(s) = names.first_mut() {
            if s.as_bytes().get(1) == Some(&b':') && s.as_bytes()[0].is_ascii_alphabetic() {
                *s = &s[2..];
            }
        }
    }
    names.last().copied().filter(|s| permitted(s, &IDENTIFIER))
}
fn package<'a>(program: &str, args: &'a Value) -> Option<&'a str> {
    let lower = program.to_ascii_lowercase();
    let program = lower.strip_suffix(".cmd").unwrap_or(&lower);
    let program = program.strip_suffix(".exe").unwrap_or(program);
    let switches: &[&str] = match program {
        "npx" => &["-y", "--yes", "--no-install"],
        "bunx" => &["--bun", "--no-install"],
        "uvx" => &["--offline", "--isolated", "--no-cache"],
        "pnpx" => &[],
        _ => return None,
    };
    let mut options = true;
    for arg in args.as_array()? {
        let arg = arg.as_str()?;
        if options && switches.contains(&arg) {
            continue;
        }
        if options && arg == "--" {
            options = false;
            continue;
        }
        return (within(arg, 200) && permitted(arg, &PACKAGE)).then_some(arg);
    }
    None
}
fn launch_digest(parts: &[&str]) -> String {
    let mut bytes = vec![b'['];
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            bytes.push(b',')
        }
        if part.contains(super::pyjson::SURROGATE_ESCAPE) {
            bytes.push(b'"');
            for cp in super::pyjson::escaped_code_points(part) {
                if let Some(ch) = char::from_u32(cp) {
                    let mut buf = [0u8; 4];
                    let mut encoded = Vec::new();
                    guard_contracts::write_json_string(ch.encode_utf8(&mut buf), &mut encoded);
                    bytes.extend_from_slice(&encoded[1..encoded.len() - 1]);
                } else {
                    bytes.extend_from_slice(format!("\\u{cp:04x}").as_bytes());
                }
            }
            bytes.push(b'"');
        } else {
            guard_contracts::write_json_string(part, &mut bytes)
        }
    }
    bytes.push(b']');
    format!("{:x}", Sha256::digest(bytes))
}
pub fn launcher_identity(name: &str, server: &Value) -> Option<String> {
    let command = server["command"].as_str().filter(|s| within(s, 200))?;
    let program = command_name(trim(command))?;
    let args = server["args"].as_array()?;
    let args = json!(&args[..args.len().min(32)]);
    let pkg = package(program, &args)?;
    Some(launch_digest(&[name, &program.to_ascii_lowercase(), pkg]))
}
pub fn registry_launch_identity(entry: &Value) -> Option<String> {
    let registry = entry["registryType"]
        .as_str()
        .filter(|s| matches!(*s, "npm" | "pypi"))?;
    let identifier = entry["identifier"]
        .as_str()
        .filter(|s| within(s, 200) && permitted(s, &PACKAGE))?;
    let version = entry["version"]
        .as_str()
        .filter(|s| permitted(s, &IDENTIFIER))?;
    Some(launch_digest(&[registry, identifier, version]))
}
pub fn public_http_host(value: &Value) -> Option<(String, String, u16)> {
    let url = value.as_str()?;
    if url.contains('\\') || url.chars().any(|c| python_space(c) || c < ' ') {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let (host, port_text) = if let Some(bracket) = authority.strip_prefix('[') {
        // CPython accepts RFC IPvFuture literals. Its subsequent DNS-label
        // filter also accepts a subset (e.g. v1.example); keep that exact
        // historical public surface without admitting IPv6 addresses.
        let (host, tail) = bracket.split_once(']')?;
        let (version, part) = host.strip_prefix('v')?.split_once('.')?;
        if version.is_empty() || !version.bytes().all(|b| b.is_ascii_hexdigit()) || part.is_empty()
        {
            return None;
        }
        let port = if tail.is_empty() {
            ""
        } else {
            tail.strip_prefix(':')?
        };
        (host, port)
    } else {
        if authority.contains(['[', ']']) {
            return None;
        }
        match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, port),
            Some(_) => return None,
            None => (authority, ""),
        }
    };
    let port = if port_text.is_empty() {
        None
    } else {
        if !port_text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let number = port_text.parse::<u16>().ok()?;
        if number == 0 {
            return None;
        }
        Some(number)
    };
    let host = host.to_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    if !within(host, 200)
        || !host.contains('.')
        || CREDENTIAL.is_match(host)
        || [
            ".local",
            ".localhost",
            ".internal",
            ".lan",
            ".corp",
            ".home",
            ".arpa",
            ".onion",
        ]
        .iter()
        .any(|s| host.ends_with(s))
    {
        return None;
    }
    if !host.rsplit('.').next()?.chars().all(|c| c.is_alphabetic())
        || !host.split('.').all(|label| DNS.is_match(label))
    {
        return None;
    }
    let port = port.unwrap_or(if scheme == "https" { 443 } else { 80 });
    Some((host.to_owned(), scheme, port))
}
pub fn server_binding(name: &str, entry: &Value) -> Option<String> {
    if let (Some(command), Some(args)) = (
        entry["command"].as_str().filter(|s| within(s, 200)),
        entry["args"].as_array().filter(|a| !a.is_empty()),
    ) {
        let program = command_name(command).unwrap_or("").to_ascii_lowercase();
        let program = program.strip_suffix(".exe").unwrap_or(&program);
        let mut script = &args[0];
        if matches!(program, "python" | "python3") {
            for item in args.iter().take(8) {
                script = item;
                if !item
                    .as_str()
                    .is_some_and(|s| matches!(s, "-I" | "-B" | "-S" | "-s" | "-E" | "-u" | "-O"))
                {
                    break;
                }
            }
        }
        let script = script
            .as_str()
            .filter(|s| within(s, 200) && permitted(s, &SCRIPT))?;
        if (matches!(program, "python" | "python3") && script.ends_with(".py"))
            || (matches!(program, "node" | "bun")
                && [".js", ".cjs", ".mjs", ".ts"]
                    .iter()
                    .any(|s| script.ends_with(s)))
        {
            return Some(launch_digest(&[
                name,
                program,
                script.strip_prefix("./").unwrap_or(script),
            ]));
        }
    }
    for key in ["httpUrl", "url", "endpoint"] {
        if entry[key].as_str().is_some_and(|s| within(s, 2048)) {
            if let Some((host, scheme, port)) = public_http_host(&entry[key]) {
                return Some(launch_digest(&[name, &scheme, &host, &port.to_string()]));
            }
        }
    }
    None
}
fn env_vars(server: &Value) -> Vec<&str> {
    let mut names = BTreeSet::new();
    if let Some(env) = server["env"].as_object() {
        for value in env.values().filter_map(Value::as_str) {
            if permitted(value, &ENV) {
                names.insert(value);
            }
        }
    }
    if let Some(headers) = server["headers"].as_object() {
        for value in headers.values().filter_map(Value::as_str) {
            for cap in TEMPLATE.captures_iter(value) {
                if let Some(name) = cap
                    .get(1)
                    .map(|m| m.as_str())
                    .filter(|s| permitted(s, &ENV))
                {
                    names.insert(name);
                }
            }
        }
    }
    names.into_iter().collect()
}
pub fn server_surface(name: &str, server: &Value) -> Value {
    let command = server["command"].as_str().map(trim).unwrap_or("");
    let program = (!command.is_empty())
        .then(|| command_name(command))
        .flatten();
    json!({"name":if permitted(name,&IDENTIFIER){name}else{"withheld"},"transport":if !command.is_empty(){"stdio"}else if server["transport"]=="sse"{"sse"}else{"http"},"command":program,
       "package":program.and_then(|p|package(p,&server["args"])),"host":if command.is_empty(){public_http_host(&server["url"]).map(|v|v.0)}else{None},"env_vars":env_vars(server)})
}
