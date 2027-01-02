//! `inventory_contract_redaction` path half — `redact_local_path`,
//! `_redact_known_path` and `_redact_command_value`, the three functions that
//! decide which parts of a local path and an exported command string leave the
//! machine.
//!
//! Four CPython behaviours decide the output and none is the Rust default:
//!
//! * `pathlib.Path` is `PurePosixPath` on unix and `PureWindowsPath` on
//!   Windows. The flavour is not cosmetic here: a Windows path parsed with
//!   POSIX rules keeps `C:\Users\someone` as one component, so `relative_to`
//!   never matches the home prefix and the `path.name` fallback would export
//!   the whole private path as a "name". [`PyNativePath`] parses the way the
//!   runtime platform's `pathlib` does.
//! * `Path.resolve()` is non-strict: it canonicalizes the longest existing
//!   prefix, resolves symlinks along it and invents the rest. Rust's
//!   `canonicalize` fails outright on a missing component. The unix side
//!   reuses [`crate::codex_output_fs::resolve`], CPython's
//!   `posixpath._joinrealpath` port, so a symlink loop stays the
//!   `RuntimeError` these callers catch.
//! * `relative_to` compares components, and on Windows `pathlib` compares them
//!   case-insensitively, so `C:\USERS\me\x` is inside `C:\Users\me`.
//! * CPython `re` treats `\s`/`\S` as `Py_UNICODE_ISSPACE` (U+001C..U+001F
//!   included) and folds `İ`/`ı` onto `i` under `re.IGNORECASE`, so a naive
//!   port of the command-value patterns leaks `--token\u{1d}abc` and
//!   `ap\u{131}_key=abc`.
//!
//! One divergence is deliberate. [`crate::codex_output_fs::resolve`] does not
//! model the POSIX double-slash root, so a `//`-rooted candidate resolves to
//! `None` here and takes the bare-name fallback where CPython would have kept
//! the `{home}/` or `{workspace}/` form. That drops context rather than
//! exporting a private prefix, which is the safe direction for this caller;
//! `double_slash_root_falls_back_to_the_bare_name` pins it so the fallback
//! cannot quietly turn into an export.
//!
//! `scripts/ci/generate_inventory_path_parity.py` records the corpus in
//! `testdata/inventory_path_parity.json` that pins every case below.

use std::path::Path;
use std::sync::LazyLock;

use fancy_regex::Regex as FancyRegex;
use regex::Regex;

use serde_json::{Map, Value};

use crate::inventory_contract::InventoryRedactionApi;
use crate::inventory_redaction::{
    assert_serialized_inventory_payload_safe, redact_url, safe_json, safe_source_detail,
    substitute_sensitive_values, PYTHON_SPACE_CLASS, PYTHON_WORD_CLASS,
};

/// CPython `re.IGNORECASE` folds `İ` (U+0130) and `ı` (U+0131) onto `i`;
/// Rust's simple case folding leaves both alone. The serializer half folds the
/// subject before matching, but these patterns substitute into the subject, so
/// the equivalents are spelled into the pattern instead. `ſ` needs no help:
/// Rust folds it onto `s` already, as CPython does.
const PYTHON_I: &str = r"[i\x{130}\x{131}]";

#[path = "inventory_path_spelling.rs"]
mod spelling;
#[cfg(test)]
use spelling::split_root;
pub(crate) use spelling::PyNativePath;
use spelling::{relative_as_posix, resolve};

/// `redact_local_path` (:22-31) — the home boundary, or just the file name.
pub fn redact_local_path(path: &str, home_dir: Option<&Path>, cwd: &Path) -> String {
    redact_local_path_with(path, home_dir, cwd, &resolve)
}
pub fn redact_local_path_with(
    path: &str,
    home_dir: Option<&Path>,
    cwd: &Path,
    resolver: &dyn Fn(&str, &Path) -> Option<String>,
) -> String {
    let candidate = PyNativePath::new(path);
    let Some(home_dir) = home_dir else {
        return candidate.name().to_owned();
    };
    let fallback = || candidate.name().to_owned();
    let (Some(resolved), Some(home)) = (
        resolver(path, cwd),
        resolver(&home_dir.to_string_lossy(), cwd),
    ) else {
        return fallback();
    };
    match PyNativePath::new(&resolved).relative_to(&PyNativePath::new(&home)) {
        Some(parts) => format!("{{home}}/{}", relative_as_posix(&parts)),
        None => fallback(),
    }
}

/// `_redact_known_path` (:155-169) — home first, then the workspace, then the
/// bare file name. A relative path is already free of the private prefix.
pub fn redact_known_path(
    value: &str,
    home_dir: &Path,
    workspace_dir: Option<&Path>,
    cwd: &Path,
) -> String {
    redact_known_path_with(value, home_dir, workspace_dir, cwd, &resolve)
}
fn redact_known_path_with(
    value: &str,
    home_dir: &Path,
    workspace_dir: Option<&Path>,
    cwd: &Path,
    resolver: &dyn Fn(&str, &Path) -> Option<String>,
) -> String {
    let path = PyNativePath::new(value);
    if !path.is_absolute() {
        return value.to_owned();
    }
    let home_redacted = redact_local_path_with(value, Some(home_dir), cwd, resolver);
    if home_redacted.starts_with("{home}/") {
        return home_redacted;
    }
    let Some(workspace_dir) = workspace_dir else {
        return path.name().to_owned();
    };
    let (Some(resolved), Some(workspace)) = (
        resolver(value, cwd),
        resolver(&workspace_dir.to_string_lossy(), cwd),
    ) else {
        return path.name().to_owned();
    };
    match PyNativePath::new(&resolved).relative_to(&PyNativePath::new(&workspace)) {
        Some(parts) => format!("{{workspace}}/{}", relative_as_posix(&parts)),
        None => path.name().to_owned(),
    }
}

/// `\b[a-z][a-z0-9+.-]*://[^\s]+` — every URL inside the command text. The
/// scheme classes carry the `I`-like characters because CPython's `(?i)[a-z]`
/// matches `\u{130}` and `\u{131}` and Rust's does not.
static COMMAND_URL_RE: LazyLock<FancyRegex> = LazyLock::new(|| {
    FancyRegex::new(&format!(
        r"(?i)(?<![{word}])[a-z{extras}][a-z0-9+.\-{extras}]*://[^{space}]+",
        word = PYTHON_WORD_CLASS,
        extras = r"\x{130}\x{131}",
        space = PYTHON_SPACE_CLASS,
    ))
    .expect("command url pattern")
});

/// `(^|\s)(/[^\s]+)` — an absolute path argument; on Windows one may also
/// start with a drive.
static COMMAND_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    let root = if cfg!(windows) {
        r"(?:[A-Za-z]:)?[/\\]"
    } else {
        "/"
    };
    Regex::new(&format!(
        r"(^|[{PYTHON_SPACE_CLASS}])({root}[^{PYTHON_SPACE_CLASS}]+)",
    ))
    .expect("command path pattern")
});

/// A drive or share path in quotes, which Windows needs around one that holds
/// a space. It ends at its closing quote, or with the text.
#[cfg(windows)]
static COMMAND_QUOTED_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(")((?:[A-Za-z]:[/\\]|\\\\)[^"]*)|(')((?:[A-Za-z]:[/\\]|\\\\)[^']*)"#)
        .expect("command quoted path pattern")
});

/// `(?i)(authorization:\s*bearer\s+)\S+`.
static COMMAND_BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)(author{PYTHON_I}zat{PYTHON_I}on:[{PYTHON_SPACE_CLASS}]*bearer[{PYTHON_SPACE_CLASS}]+)[^{PYTHON_SPACE_CLASS}]+",
    ))
    .expect("command bearer pattern")
});

/// `(?i)((?:api[_-]?key|auth|password|secret|token)=)\S+`.
static COMMAND_ASSIGNMENT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)((?:ap{PYTHON_I}[_-]?key|auth|password|secret|token)=)[^{PYTHON_SPACE_CLASS}]+",
    ))
    .expect("command assignment pattern")
});

/// `(?i)((?:--)?(?:api[_-]?key|auth|password|secret|token)\s+)\S+`.
static COMMAND_OPTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)((?:--)?(?:ap{PYTHON_I}[_-]?key|auth|password|secret|token)[{PYTHON_SPACE_CLASS}]+)[^{PYTHON_SPACE_CLASS}]+",
    ))
    .expect("command option pattern")
});

/// `_redact_command_value` (:172-198) — the four `re.sub` passes, in order.
pub fn redact_command_value(
    value: &str,
    home_dir: &Path,
    workspace_dir: Option<&Path>,
    cwd: &Path,
) -> String {
    redact_command_value_with(value, home_dir, workspace_dir, cwd, &resolve)
}
pub fn redact_command_value_with(
    value: &str,
    home_dir: &Path,
    workspace_dir: Option<&Path>,
    cwd: &Path,
    resolver: &dyn Fn(&str, &Path) -> Option<String>,
) -> String {
    let redacted = substitute_urls(value);
    #[cfg(windows)]
    let redacted =
        COMMAND_QUOTED_PATH_RE.replace_all(&redacted, |captures: &regex::Captures<'_>| {
            let quote = if captures.get(1).is_some() { 1 } else { 3 };
            format!(
                "{}{}",
                &captures[quote],
                redact_known_path_with(
                    &captures[quote + 1],
                    home_dir,
                    workspace_dir,
                    cwd,
                    resolver
                )
            )
        });
    let redacted = COMMAND_PATH_RE.replace_all(&redacted, |captures: &regex::Captures<'_>| {
        format!(
            "{}{}",
            &captures[1],
            redact_known_path_with(&captures[2], home_dir, workspace_dir, cwd, resolver)
        )
    });
    let redacted = COMMAND_BEARER_RE.replace_all(&redacted, "${1}redacted");
    let redacted = COMMAND_ASSIGNMENT_RE.replace_all(&redacted, "${1}redacted");
    COMMAND_OPTION_RE
        .replace_all(&redacted, "${1}redacted")
        .into_owned()
}

/// `re.sub` with a lookbehind pattern: non-overlapping, left to right.
///
/// A backtracking bound cannot happen in CPython's `re.sub`, so there is no
/// faithful text to fall back to; the rest of the value is dropped rather than
/// emitted unredacted.
fn substitute_urls(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut cursor = 0;
    for found in COMMAND_URL_RE.find_iter(value) {
        let Ok(found) = found else {
            return out;
        };
        out.push_str(&value[cursor..found.start()]);
        out.push_str(&redact_url(found.as_str()));
        cursor = found.end();
    }
    out.push_str(&value[cursor..]);
    out
}

/// `_safe_finding_text(value, *, home_dir, workspace_dir)`.
///
/// The slice is `value[:500]` in CPython, which counts characters, so the
/// truncation is taken over `char_indices` rather than bytes.
pub fn safe_finding_text(
    value: &str,
    home_dir: &Path,
    workspace_dir: Option<&Path>,
    cwd: &Path,
) -> String {
    let redacted = substitute_sensitive_values(value);
    let redacted = redact_command_value(&redacted, home_dir, workspace_dir, cwd);
    match redacted.char_indices().nth(500) {
        Some((boundary, _)) => redacted[..boundary].to_string(),
        None => redacted,
    }
}

/// The native `InventoryRedactionApi` seam for
/// [`crate::inventory_contract::InventoryDeps`].
///
/// `cwd` is the directory CPython's `Path.resolve()` would have resolved a
/// relative candidate against. The inventory callers only ever hand these
/// functions absolute paths, so it decides nothing for them, but the seam
/// carries it rather than inventing one per call.
#[derive(Debug, Clone, Copy)]
pub struct NativeInventoryRedaction<'a> {
    pub cwd: &'a Path,
}

impl InventoryRedactionApi for NativeInventoryRedaction<'_> {
    fn redact_local_path(&self, path: &Path, home_dir: Option<&Path>) -> String {
        redact_local_path(&path.to_string_lossy(), home_dir, self.cwd)
    }

    fn _redact_known_path(
        &self,
        value: &str,
        home_dir: &Path,
        workspace_dir: Option<&Path>,
    ) -> String {
        redact_known_path(value, home_dir, workspace_dir, self.cwd)
    }

    fn _safe_finding_text(
        &self,
        value: &str,
        home_dir: &Path,
        workspace_dir: Option<&Path>,
    ) -> String {
        safe_finding_text(value, home_dir, workspace_dir, self.cwd)
    }

    fn _safe_source_detail(&self, run: &Map<String, Value>) -> String {
        safe_source_detail(run)
    }

    fn _safe_json(&self, value: &Value, parent_key: &str, parent_sensitive: bool) -> Value {
        safe_json(value, parent_key, parent_sensitive)
    }

    fn _assert_serialized_inventory_payload_safe(&self, payload: &Value) -> Result<(), String> {
        assert_serialized_inventory_payload_safe(payload)
    }
}

#[cfg(test)]
#[path = "inventory_path_redaction_tests.rs"]
mod tests;
