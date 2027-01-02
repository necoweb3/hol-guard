//! Path presence observation at the stored-skill export boundary.
//!
//! The caller has already authorized an existing stored row. This helper
//! accepts its path, the effective interpreter home and the reporting CLI's
//! working directory. It does not open the file or infer local trust.

use std::{
    fs, io,
    path::{Component, Path, PathBuf},
};

use guard_command::aibom_reporting::{StoredExportError, StoredSkillObservation};

/// The calling interpreter changed from selective stat errors to
/// os.path.exists (which treats every stat error as "not present") in 3.14.
#[derive(Clone, Copy)]
pub(crate) enum ExistsErrors {
    Selective,
    NotPresent,
}

fn missing(error: &io::Error, errors: ExistsErrors) -> bool {
    if matches!(errors, ExistsErrors::NotPresent) {
        return true;
    }
    let code = error.raw_os_error();
    #[cfg(unix)]
    if code.is_some_and(|n| matches!(n, libc::ENOENT | libc::ENOTDIR | libc::EBADF | libc::ELOOP)) {
        return true;
    }
    #[cfg(windows)]
    if code.is_some_and(|n| matches!(n, 2 | 3 | 6 | 21 | 123 | 1921 | 267)) {
        return true;
    }
    error.kind() == io::ErrorKind::NotFound
}

#[cfg(test)]
pub(crate) fn observes(
    raw: Option<&serde_json::Value>,
    cwd: &Path,
    user_home: Option<&Path>,
    errors: ExistsErrors,
) -> Result<StoredSkillObservation, StoredExportError> {
    observes_with_username(raw, cwd, user_home, None, None, errors, None)
}
pub(crate) fn observes_with_username(
    raw: Option<&serde_json::Value>,
    cwd: &Path,
    user_home: Option<&Path>,
    username: Option<&str>,
    drive_cwd: Option<&Path>,
    errors: ExistsErrors,
    codec: Option<&super::aibom_stored_export_batch::scalar_codec::ScalarCodec>,
) -> Result<StoredSkillObservation, StoredExportError> {
    let Some(raw) = raw.and_then(serde_json::Value::as_str).filter(|raw| {
        !raw.trim_matches(|character: char| {
            character.is_whitespace() || ('\u{001c}'..='\u{001f}').contains(&character)
        })
        .is_empty()
    }) else {
        return Ok(StoredSkillObservation::NotApplicable);
    };
    let spelling = expand(raw, user_home, username, codec)?;
    let observed = observed_path(&spelling, cwd, drive_cwd)?;
    if raw.contains('\0') {
        return Ok(StoredSkillObservation::Absent);
    }
    let actual = match codec {
        Some(c) => match c.filesystem_path(&observed)? {
            Some(p) => p,
            None => return Ok(StoredSkillObservation::Absent),
        },
        None => observed,
    };
    match fs::metadata(actual) {
        Ok(_) => Ok(StoredSkillObservation::Present(spelling)),
        Err(error) if missing(&error, errors) => Ok(StoredSkillObservation::Absent),
        Err(_) => Err(StoredExportError::SkillPathUnavailable),
    }
}

pub(super) fn observed_path(
    spelling: &Path,
    cwd: &Path,
    drive_cwd: Option<&Path>,
) -> Result<PathBuf, StoredExportError> {
    if spelling.is_absolute() {
        return Ok(spelling.to_owned());
    }
    if !cwd.is_absolute() {
        return Err(StoredExportError::SkillPathUnavailable);
    }
    #[cfg(windows)]
    {
        if let Some(Component::Prefix(prefix)) = spelling.components().next() {
            let root = drive_cwd.ok_or(StoredExportError::SkillPathUnavailable)?;
            let Some(Component::Prefix(root_prefix)) = root.components().next() else {
                return Err(StoredExportError::SkillPathUnavailable);
            };
            if !root.is_absolute()
                || !prefix
                    .as_os_str()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&root_prefix.as_os_str().to_string_lossy())
            {
                return Err(StoredExportError::SkillPathUnavailable);
            }
            let mut path = root.to_owned();
            path.extend(spelling.components().skip(1));
            return Ok(path);
        }
        Ok(cwd.join(spelling))
    }
    #[cfg(not(windows))]
    {
        let _ = drive_cwd;
        if spelling.has_root() || matches!(spelling.components().next(), Some(Component::Prefix(_)))
        {
            return Err(StoredExportError::SkillPathUnavailable);
        }
        Ok(cwd.join(spelling))
    }
}
fn stored_spelling(raw: &str) -> PathBuf {
    #[cfg(unix)]
    if raw.starts_with("//") && !raw.starts_with("///") {
        let mut out = PathBuf::from("//");
        for component in Path::new(&raw[2..]).components() {
            if !matches!(component, Component::CurDir) {
                out.push(component.as_os_str())
            }
        }
        return out;
    }
    #[cfg(windows)]
    return super::aibom_paths::py_path(&raw.replace('/', "\\"));
    #[cfg(not(windows))]
    super::aibom_paths::py_path(raw)
}
fn expand(
    raw: &str,
    user_home: Option<&Path>,
    username: Option<&str>,
    codec: Option<&super::aibom_stored_export_batch::scalar_codec::ScalarCodec>,
) -> Result<PathBuf, StoredExportError> {
    let mut path = stored_spelling(raw);
    if path.as_os_str().is_empty() {
        path.push(".");
    }
    let mut components = path.components();
    let Some(Component::Normal(tilde)) = components.next() else {
        return Ok(path);
    };
    let Some(name) = tilde.to_str().and_then(|name| name.strip_prefix('~')) else {
        return Ok(path);
    };
    let mut home = if name.is_empty() {
        user_home.map(Path::to_owned)
    } else {
        let home = named_home(name, user_home, username);
        #[cfg(unix)]
        let home = match (home, codec) {
            (Some(actual), Some(codec)) => codec.encoded_path(&actual).map(PathBuf::from),
            (home, None) => home,
            (None, Some(_)) => None,
        };
        #[cfg(not(unix))]
        let _ = codec;
        home
    }
    .ok_or(StoredExportError::SkillPathUnavailable)?;
    home.extend(components);
    Ok(home)
}

#[cfg(unix)]
fn named_home(name: &str, _user_home: Option<&Path>, _username: Option<&str>) -> Option<PathBuf> {
    // Same system user lookup as the caller's POSIX expanduser.
    nix::unistd::User::from_name(name).ok()??.dir.into()
}

#[cfg(windows)]
fn named_home(name: &str, user_home: Option<&Path>, username: Option<&str>) -> Option<PathBuf> {
    let home = user_home?;
    let current = username?;
    if name == current {
        return Some(home.to_owned());
    }
    if home.file_name()?.to_str()? != current {
        return None;
    }
    Some(home.parent()?.join(name))
}
#[cfg(not(any(unix, windows)))]
fn named_home(_: &str, _: Option<&Path>, _: Option<&str>) -> Option<PathBuf> {
    None
}

#[test]
fn existence_is_bound_to_the_report_caller_and_hides_unavailable_paths() {
    use serde_json::json;
    let directory = tempfile::tempdir().unwrap();
    let cwd = directory.path().join("cwd");
    let home = directory.path().join("home");
    fs::create_dir_all(&cwd).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(cwd.join("notes.md"), "Synthetic task notes").unwrap();
    fs::write(home.join("prefs.md"), "Synthetic preferences").unwrap();

    for (input, expected) in [
        (".", PathBuf::from(".")),
        ("notes.md", PathBuf::from("notes.md")),
        ("./notes.md", PathBuf::from("notes.md")),
        ("~/prefs.md", home.join("prefs.md")),
    ] {
        match observes(
            Some(&json!(input)),
            &cwd,
            Some(&home),
            ExistsErrors::Selective,
        )
        .unwrap()
        {
            StoredSkillObservation::Present(candidate) => assert_eq!(candidate, expected),
            _ => panic!("expected a present fixture"),
        }
    }
    for input in ["missing.md", "notes.md/missing.md", "file\0name"] {
        assert!(matches!(
            observes(
                Some(&json!(input)),
                &cwd,
                Some(&home),
                ExistsErrors::NotPresent
            ),
            Ok(StoredSkillObservation::Absent)
        ));
    }
    for unbound in ["~", "~/prefs.md"] {
        assert!(matches!(
            observes(Some(&json!(unbound)), &cwd, None, ExistsErrors::Selective),
            Err(StoredExportError::SkillPathUnavailable)
        ));
    }
    assert!(matches!(
        observes(
            Some(&json!("\u{001c}\u{001f}")),
            &cwd,
            Some(&home),
            ExistsErrors::Selective
        ),
        Ok(StoredSkillObservation::NotApplicable)
    ));
}

#[test]
fn caller_version_controls_non_missing_stat_errors() {
    let deny = io::Error::new(io::ErrorKind::PermissionDenied, "fixture");
    let absent = io::Error::new(io::ErrorKind::NotFound, "fixture");
    assert!(!missing(&deny, ExistsErrors::Selective));
    assert!(missing(&deny, ExistsErrors::NotPresent));
    assert!(missing(&absent, ExistsErrors::Selective));
}

#[cfg(all(test, windows))]
#[test]
fn windows_caller_path_spellings_are_resolved_without_network_or_stat() {
    let cwd = Path::new(r"D:\work");
    let home = Path::new(r"C:\Users\current");
    let drive = Path::new(r"C:\drive");
    for (raw, expected) in [
        (r"~another\notes.md", r"C:\Users\another\notes.md"),
        (r"C:notes.md", r"C:\drive\notes.md"),
        (r"\notes.md", r"D:\notes.md"),
        (r"~\notes.md", r"C:\Users\current\notes.md"),
        (r"C:\Sample\notes.md", r"C:\Sample\notes.md"),
        ("notes.md", r"D:\work\notes.md"),
        (
            "//example-host/share/notes.md",
            r"\\example-host\share\notes.md",
        ),
        (
            r"\\example-host/share/notes.md",
            r"\\example-host\share\notes.md",
        ),
        (
            r"\\example-host\share\notes.md",
            r"\\example-host\share\notes.md",
        ),
        ("C:/Example/notes.md", r"C:\Example\notes.md"),
    ] {
        let spelling = expand(raw, Some(home), Some("current"), None).unwrap();
        assert_eq!(
            observed_path(&spelling, cwd, Some(drive)).unwrap(),
            Path::new(expected),
            "{raw}"
        );
    }
    let spelling = expand(r"C:notes.md", Some(home), Some("current"), None).unwrap();
    assert!(observed_path(&spelling, cwd, None).is_err());
}

#[cfg(windows)]
#[test]
fn named_profile_expansion_preserves_cpython_case_checks() {
    let home = Path::new(r"C:\Users\Alice");
    assert_eq!(
        named_home("alice", Some(home), Some("alice")),
        Some(home.to_owned())
    );
    for name in ["Alice", "ALICE", "bob"] {
        assert_eq!(named_home(name, Some(home), Some("alice")), None);
    }
    assert_eq!(
        named_home("bob", Some(home), Some("Alice")),
        Some(PathBuf::from(r"C:\Users\bob"))
    );
}
