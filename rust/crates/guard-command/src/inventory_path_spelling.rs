//! CPython native path spelling and weak canonicalization.

use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

/// `pathlib.PurePath` on the runtime platform's flavour.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PyNativePath {
    drive: String,
    root: String,
    comps: Vec<String>,
}

impl PyNativePath {
    pub(crate) fn new(text: &str) -> Self {
        let (drive, root, comps) = parse_native(text);
        Self { drive, root, comps }
    }

    /// `PurePath.is_absolute()`: a POSIX root, or a Windows drive *and* root.
    pub(crate) fn is_absolute(&self) -> bool {
        if cfg!(windows) {
            !self.drive.is_empty() && !self.root.is_empty()
        } else {
            !self.root.is_empty()
        }
    }

    /// `PurePath.name`.
    pub(crate) fn name(&self) -> &str {
        self.comps.last().map_or("", String::as_str)
    }

    /// `PurePath.parts`: the drive and root fused into one anchor, then the
    /// components. Only the parity tests read it; the ported functions reach
    /// for [`Self::name`] and [`Self::relative_to`].
    #[cfg(test)]
    pub(crate) fn parts(&self) -> Vec<String> {
        let anchor = format!("{}{}", self.drive, self.root);
        let mut parts = Vec::with_capacity(self.comps.len() + 1);
        if !anchor.is_empty() {
            parts.push(anchor);
        }
        parts.extend(self.comps.iter().cloned());
        parts
    }

    /// `Path.relative_to` as a component list; `None` is the `ValueError`.
    pub(crate) fn relative_to(&self, base: &Self) -> Option<Vec<String>> {
        if normcase(&self.drive) != normcase(&base.drive) || self.root != base.root {
            return None;
        }
        if self.comps.len() < base.comps.len() {
            return None;
        }
        let matches = self
            .comps
            .iter()
            .zip(base.comps.iter())
            .all(|(mine, theirs)| normcase(mine) == normcase(theirs));
        if !matches {
            return None;
        }
        Some(self.comps[base.comps.len()..].to_vec())
    }
}

/// `PurePath.as_posix()` of a relative path; `Path('.')` for the empty one,
/// which is what `relative_to` returns when the two paths are equal.
pub(super) fn relative_as_posix(parts: &[String]) -> String {
    if parts.is_empty() {
        return ".".to_owned();
    }
    parts.join("/")
}

/// `os.path.normcase`: identity on POSIX, lower-case on Windows, which is how
/// `pathlib` compares Windows path components.
fn normcase(text: &str) -> String {
    if cfg!(windows) {
        text.to_lowercase()
    } else {
        text.to_owned()
    }
}

#[cfg(not(windows))]
fn parse_native(text: &str) -> (String, String, Vec<String>) {
    let root = if text.starts_with("//") && !text.starts_with("///") {
        "//"
    } else if text.starts_with('/') {
        "/"
    } else {
        ""
    };
    (
        String::new(),
        root.to_owned(),
        split_components(text, false),
    )
}

#[cfg(windows)]
fn parse_native(text: &str) -> (String, String, Vec<String>) {
    let (drive, mut root, rest) = split_root(text);
    // `PurePath._parse_path`'s fix-up: a bare `\\\\server\\share` or
    // `\\\\?\\UNC\\server\\share` drive is rooted even though `splitroot` found
    // no separator after it, which is what makes it absolute and what lets
    // `relative_to` match it against a path below it.
    if root.is_empty() && drive.starts_with('\\') && !drive.ends_with('\\') {
        let drive_parts: Vec<&str> = drive.split('\\').collect();
        let rooted = match drive_parts.len() {
            // `"x" in "?."` is CPython's test, so the empty string and `?.`
            // itself count as the device prefixes it excludes.
            4 => !"?.".contains(drive_parts[2]),
            6 => true,
            _ => false,
        };
        if rooted {
            root = "\\".to_owned();
        }
    }
    (drive, root, split_components(&rest, true))
}

/// `ntpath.splitroot`: the drive, the single separator that makes the path
/// rooted, and the remainder.
///
/// The degenerate cases are the ones that matter. `\\\\server\\share` is a drive
/// with no root, so `PureWindowsPath` calls it relative; `///` is a drive of
/// three separators and no root at all; and `C:///x` has a one-separator root
/// however many separators were typed.
///
/// Only the Windows build parses paths with it, but every build compiles it
/// under `cfg(test)` so its parity tests run on the platforms CI covers rather
/// than sitting unbuilt behind `cfg(windows)`.
#[cfg(any(windows, test))]
pub(super) fn split_root(text: &str) -> (String, String, String) {
    let normalized = text.replace('/', "\\");
    let bytes = normalized.as_bytes();
    let separator = |index: usize| bytes.get(index) == Some(&b'\\');
    if separator(0) {
        if !separator(1) {
            return (String::new(), "\\".to_owned(), normalized[1..].to_owned());
        }
        // `\\?\UNC\server\share` keeps the whole prefix as the drive.
        // `ntpath.splitroot` upper-cases the first eight characters before
        // comparing, so `\\?\unc\server\share` is the same prefix. Matching
        // only the upper-case spelling would leave `share` as the file name,
        // and the name fallback in this module exports a file name.
        let start = if normalized
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"\\?\UNC\"))
        {
            8
        } else {
            2
        };
        let whole = (normalized.clone(), String::new(), String::new());
        let Some(server_end) = normalized.get(start..).and_then(|rest| rest.find('\\')) else {
            return whole;
        };
        let server_end = start + server_end;
        let Some(share_end) = normalized
            .get(server_end + 1..)
            .and_then(|rest| rest.find('\\'))
        else {
            return whole;
        };
        let share_end = server_end + 1 + share_end;
        return (
            normalized[..share_end].to_owned(),
            "\\".to_owned(),
            normalized[share_end + 1..].to_owned(),
        );
    }
    // `ntpath.splitroot` tests the second *character* for the colon, so a drive
    // letter may be any character, not only an ASCII one. Reading byte 1 would
    // see a continuation byte for a path like `\u{e9}:\\Users\\alice` and call an
    // absolute path relative, which would send it back unredacted.
    if let Some((colon, ':')) = normalized.char_indices().nth(1) {
        let drive_end = colon + 1;
        if separator(drive_end) {
            return (
                normalized[..drive_end].to_owned(),
                "\\".to_owned(),
                normalized[drive_end + 1..].to_owned(),
            );
        }
        return (
            normalized[..drive_end].to_owned(),
            String::new(),
            normalized[drive_end..].to_owned(),
        );
    }
    (String::new(), String::new(), normalized)
}

/// The components `pathlib` keeps: separator-delimited, minus the empty ones
/// and `.`. `..` survives, which is why `Path('a/..').name` is `'..'`.
fn split_components(text: &str, windows: bool) -> Vec<String> {
    text.split(|c| c == '/' || (windows && c == '\\'))
        .filter(|part| !part.is_empty() && *part != ".")
        .map(str::to_owned)
        .collect()
}

/// `Path.resolve()` against `cwd`. `None` is the `OSError`/`RuntimeError` the
/// Python callers catch, including a symlink loop.
///
/// `cwd` replaces CPython's `os.getcwd()`: the resident resolves a request
/// against the working directory the request context proved, not the
/// runtime's own. An empty `cwd` is the caller stating it has none, because
/// its own directory was deleted and `os.getcwd()` would have raised. A
/// relative value is then unresolvable, exactly as it was for the Python this
/// replaces; resolving it against the resident's directory would answer about
/// a directory the caller never stood in.
#[cfg(not(windows))]
pub(super) fn resolve(text: &str, cwd: &Path) -> Option<String> {
    use crate::codex_output_py::PyPath;

    let candidate = PyPath::new(text);
    let absolute = if candidate.is_absolute() {
        candidate
    } else {
        if cwd.as_os_str().is_empty() {
            return None;
        }
        PyPath::new(&cwd.to_string_lossy()).join(text)
    };
    crate::codex_output_fs::resolve(&absolute).map(|resolved| resolved.to_string())
}

#[cfg(windows)]
pub(super) fn resolve(text: &str, cwd: &Path) -> Option<String> {
    let candidate = if PyNativePath::new(text).is_absolute() {
        PathBuf::from(text)
    } else {
        if cwd.as_os_str().is_empty() {
            return None;
        }
        cwd.join(text)
    };
    weak_canonicalize(&candidate).map(|resolved| resolved.to_string_lossy().into_owned())
}

/// `Path.resolve(strict=False)`: canonicalize the deepest existing prefix and
/// append the remainder, collapsing the `..` segments `realpath` would.
#[cfg(windows)]
fn weak_canonicalize(path: &Path) -> Option<PathBuf> {
    use crate::runtime_read_paths::canonicalize_text;

    if let Ok(resolved) = canonicalize_text(path) {
        return Some(resolved);
    }
    let mut prefix = path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(resolved) = canonicalize_text(&prefix) {
            let mut out = resolved;
            for part in tail.iter().rev() {
                if part == ".." {
                    out.pop();
                    continue;
                }
                if part == "." {
                    continue;
                }
                out.push(part);
            }
            return Some(out);
        }
        let name = prefix.file_name()?.to_os_string();
        tail.push(name);
        if !prefix.pop() {
            return None;
        }
    }
}
