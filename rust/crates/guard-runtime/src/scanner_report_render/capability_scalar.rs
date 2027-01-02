use super::pyjson::{escaped_code_points, PyVal};
use regex::Regex;
use std::sync::LazyLock;
use unicode_normalization::UnicodeNormalization;
pub static SECRET_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:ap[iİı][_-]?key|author[iİı]zat[iİı]on|credent[iİı]al|password|secret|token|pr[iİı]vate[_-]?key)",
    )
    .unwrap()
});
pub static SECRET_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:bearer[\s\x1c-\x1f]+|(?:^|[^\p{L}\p{N}_])(?:gh[pous]_|sk-)[a-zİı0-9_-]+|(?:secret|token|password|ap[iİı][_-]?key)(?:[\s\x1c-\x1f]+|[\s\x1c-\x1f]*[=:]))").unwrap()
});
pub static URL_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:endpo[iİı]nt|host|or[iİı]g[iİı]n|url|ur[iİı]|remote|server)").unwrap()
});
static PATH_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:f[iİı]le|path|d[iİı]rectory|folder|workspace|mount)").unwrap()
});
static ENV: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A[A-Za-z_][A-Za-z0-9_]*\z").unwrap());
static ASSIGN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[A-Za-z_][A-Za-z0-9_]*=").unwrap());
static SCHEME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[A-Za-z][A-Za-z0-9+.-]*\z").unwrap());
static URL_SHAPED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\A[a-z][a-z0-9+.-]*://").unwrap());
static HOME_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A/(?:Users|home)/[^/]+").unwrap());
static WINDOWS_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\A[A-Za-z]:[\\/](?:Users|Documents and Settings)[\\/][^\\/]+").unwrap()
});
pub fn space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}
pub fn trim(s: &str) -> &str {
    s.trim_matches(space)
}
pub fn command_category(s: &str) -> bool {
    matches!(s, "commands" | "hooks" | "subprocesses")
}
fn redact_path(text: &str) -> String {
    WINDOWS_PATH
        .replace(&HOME_PATH.replace(text, "/<user>"), "<user>")
        .into_owned()
}
fn valid_netloc(netloc: &str) -> bool {
    // Python rejects Unicode characters whose NFKC form introduces an
    // authority delimiter; the rule deliberately runs before stripping userinfo.
    if !netloc.is_ascii() {
        let no_delimiters = netloc
            .chars()
            .filter(|c| !matches!(c, '@' | ':' | '#' | '?'))
            .collect::<String>();
        if no_delimiters
            .nfkc()
            .any(|c| matches!(c, '/' | '?' | '#' | '@' | ':'))
        {
            return false;
        }
    }
    if netloc.contains(['[', ']']) {
        let Some((_, tail)) = netloc.split_once('[') else {
            return false;
        };
        let Some((host, _)) = tail.split_once(']') else {
            return false;
        };
        if let Some(rest) = host.strip_prefix('v') {
            let Some((version, addr)) = rest.split_once('.') else {
                return false;
            };
            return !version.is_empty()
                && version.bytes().all(|b| b.is_ascii_hexdigit())
                && !addr.is_empty();
        }
        let ip = host.split_once('%').map_or(host, |(ip, _)| ip);
        return ip.parse::<std::net::Ipv6Addr>().is_ok();
    }
    true
}
// Python str.isdigit(), including its non-decimal digit characters.
const DIGIT_RANGES: &[(u32, u32)] = &[
    (0x30, 0x39),
    (0xb2, 0xb3),
    (0xb9, 0xb9),
    (0x660, 0x669),
    (0x6f0, 0x6f9),
    (0x7c0, 0x7c9),
    (0x966, 0x96f),
    (0x9e6, 0x9ef),
    (0xa66, 0xa6f),
    (0xae6, 0xaef),
    (0xb66, 0xb6f),
    (0xbe6, 0xbef),
    (0xc66, 0xc6f),
    (0xce6, 0xcef),
    (0xd66, 0xd6f),
    (0xde6, 0xdef),
    (0xe50, 0xe59),
    (0xed0, 0xed9),
    (0xf20, 0xf29),
    (0x1040, 0x1049),
    (0x1090, 0x1099),
    (0x1369, 0x1371),
    (0x17e0, 0x17e9),
    (0x1810, 0x1819),
    (0x1946, 0x194f),
    (0x19d0, 0x19da),
    (0x1a80, 0x1a89),
    (0x1a90, 0x1a99),
    (0x1b50, 0x1b59),
    (0x1bb0, 0x1bb9),
    (0x1c40, 0x1c49),
    (0x1c50, 0x1c59),
    (0x2070, 0x2070),
    (0x2074, 0x2079),
    (0x2080, 0x2089),
    (0x2460, 0x2468),
    (0x2474, 0x247c),
    (0x2488, 0x2490),
    (0x24ea, 0x24ea),
    (0x24f5, 0x24fd),
    (0x24ff, 0x24ff),
    (0x2776, 0x277e),
    (0x2780, 0x2788),
    (0x278a, 0x2792),
    (0xa620, 0xa629),
    (0xa8d0, 0xa8d9),
    (0xa900, 0xa909),
    (0xa9d0, 0xa9d9),
    (0xa9f0, 0xa9f9),
    (0xaa50, 0xaa59),
    (0xabf0, 0xabf9),
    (0xff10, 0xff19),
    (0x104a0, 0x104a9),
    (0x10a40, 0x10a43),
    (0x10d30, 0x10d39),
    (0x10e60, 0x10e68),
    (0x11052, 0x1105a),
    (0x11066, 0x1106f),
    (0x110f0, 0x110f9),
    (0x11136, 0x1113f),
    (0x111d0, 0x111d9),
    (0x112f0, 0x112f9),
    (0x11450, 0x11459),
    (0x114d0, 0x114d9),
    (0x11650, 0x11659),
    (0x116c0, 0x116c9),
    (0x11730, 0x11739),
    (0x118e0, 0x118e9),
    (0x11950, 0x11959),
    (0x11c50, 0x11c59),
    (0x11d50, 0x11d59),
    (0x11da0, 0x11da9),
    (0x11f50, 0x11f59),
    (0x16a60, 0x16a69),
    (0x16ac0, 0x16ac9),
    (0x16b50, 0x16b59),
    (0x1d7ce, 0x1d7ff),
    (0x1e140, 0x1e149),
    (0x1e2f0, 0x1e2f9),
    (0x1e4f0, 0x1e4f9),
    (0x1e950, 0x1e959),
    (0x1f100, 0x1f10a),
    (0x1fbf0, 0x1fbf9),
];
fn py_digit(s: &str) -> bool {
    !s.is_empty()
        && escaped_code_points(s).all(|cp| DIGIT_RANGES.iter().any(|&(a, b)| a <= cp && cp <= b))
}
fn origin(text: &str) -> Option<String> {
    let source = if text.contains("://") || text.starts_with("//") {
        text.to_owned()
    } else {
        format!("//{text}")
    };
    let source = source
        .trim_start_matches(|c: char| c <= ' ')
        .replace(['\n', '\r', '\t'], "");
    let (scheme, rest) =
        if let Some((scheme, rest)) = source.split_once(':').filter(|(s, _)| SCHEME.is_match(s)) {
            (scheme.to_ascii_lowercase(), rest)
        } else {
            (String::new(), source.as_str())
        };
    let rest = rest.strip_prefix("//")?;
    let netloc = rest.split(['/', '?', '#']).next()?;
    if !valid_netloc(netloc) {
        return None;
    }
    let netloc = netloc.rsplit('@').next()?;
    if netloc.is_empty() {
        return None;
    }
    let origin = if netloc.starts_with('[') {
        let closing = netloc.find(']')?;
        let mut origin = netloc[..=closing].to_lowercase();
        let port = &netloc[closing + 1..];
        if port.strip_prefix(':').is_some_and(py_digit) {
            origin.push_str(port)
        }
        origin
    } else {
        match netloc.rsplit_once(':') {
            Some((host, port)) if py_digit(port) => format!("{}:{port}", host.to_lowercase()),
            _ => netloc.to_lowercase(),
        }
    };
    Some(if scheme.is_empty() {
        origin
    } else {
        format!("{scheme}://{origin}")
    })
}
pub fn safe_scalar(value: &PyVal, key: &str, category: &str) -> Option<String> {
    match value {
        PyVal::Bool(b) => return b.then(|| "enabled".into()),
        PyVal::Int(_) | PyVal::Float(_) => return value.scalar_text(),
        _ => (),
    }
    let text = value
        .as_str()?
        .split(space)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() || escaped_code_points(&text).count() > 180 || SECRET_KEY.is_match(key) {
        return None;
    }
    if category == "environment_keys" {
        let name = trim(text.split('=').next().unwrap_or(""));
        return (ENV.is_match(name) && !SECRET_KEY.is_match(name)).then(|| name.to_owned());
    }
    let url_shaped = URL_SHAPED.is_match(&text) || text.starts_with("//");
    if (category == "network_destinations" || URL_KEY.is_match(key))
        && !url_shaped
        && SECRET_VALUE.is_match(&text)
    {
        return None;
    }
    if category == "network_destinations" || URL_KEY.is_match(key) || url_shaped {
        return origin(&text);
    }
    if command_category(category) {
        let mut skip = false;
        for token in text.split(space).filter(|s| !s.is_empty()) {
            if skip {
                skip = false;
                continue;
            }
            if token.starts_with("--") {
                skip = !token.contains('=');
                continue;
            }
            if token.eq_ignore_ascii_case("bearer") {
                skip = true;
                continue;
            }
            if ASSIGN.is_match(token)
                || token
                    .split_once('=')
                    .is_some_and(|(key, _)| SECRET_KEY.is_match(key))
                || SECRET_VALUE.is_match(token)
            {
                continue;
            }
            return Some(redact_path(token));
        }
        return None;
    }
    if SECRET_VALUE.is_match(&text) {
        return None;
    }
    Some(if category == "file_paths" || PATH_KEY.is_match(key) {
        redact_path(&text)
    } else {
        text
    })
}
