//! Resolve losslessly represented native paths; no new authority granted.
use super::scalar_codec::ScalarCodec;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
pub(crate) fn resolve_encoded(
    codec: &ScalarCodec,
    text: &str,
    cwd: &Path,
    drive_cwds: &BTreeMap<String, PathBuf>,
) -> Option<String> {
    let candidate = codec.filesystem_path(Path::new(text)).ok()??;
    let cwd = codec.filesystem_path(cwd).ok()??;
    #[cfg(windows)]
    let drive_cwd = match candidate.components().next() {
        Some(std::path::Component::Prefix(prefix)) if !candidate.is_absolute() => drive_cwds
            .get(&prefix.as_os_str().to_string_lossy().to_ascii_uppercase())
            .and_then(|path| codec.filesystem_path(path).ok().flatten()),
        _ => None,
    };
    #[cfg(not(windows))]
    let drive_cwd = {
        let _ = drive_cwds;
        None::<PathBuf>
    };
    let path =
        crate::aibom_stored_skill_path::observed_path(&candidate, &cwd, drive_cwd.as_deref())
            .ok()?;
    if !path.is_absolute() {
        return None;
    }
    codec.encoded_path(&resolve(&path)?)
}
#[cfg(unix)]
fn resolve(path: &Path) -> Option<PathBuf> {
    let mut seen = std::collections::HashMap::new();
    let resolved = join_realpath(PathBuf::from("/"), path, &mut seen, 0)?;
    match std::fs::metadata(&resolved) {
        Err(e) if matches!(e.raw_os_error(), Some(40 | 62)) => None,
        _ => Some(resolved),
    }
}
#[cfg(unix)]
fn join_realpath(
    mut prefix: PathBuf,
    rest: &Path,
    seen: &mut std::collections::HashMap<PathBuf, Option<PathBuf>>,
    depth: usize,
) -> Option<PathBuf> {
    use std::path::Component;
    if depth > 256 || seen.len() > 4096 {
        return None;
    }
    if rest.is_absolute() {
        prefix = PathBuf::from("/")
    }
    for part in rest.components() {
        match part {
            Component::RootDir => prefix = PathBuf::from("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                prefix.pop();
                if prefix.as_os_str().is_empty() {
                    prefix.push("/")
                }
            }
            Component::Normal(name) => {
                let path = prefix.join(name);
                if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
                    prefix = path;
                    continue;
                }
                if let Some(cached) = seen.get(&path) {
                    prefix = cached.clone()?;
                    continue;
                }
                seen.insert(path.clone(), None);
                let target = std::fs::read_link(&path).ok()?;
                prefix = join_realpath(prefix, &target, seen, depth + 1)?;
                seen.insert(path, Some(prefix.clone()));
            }
            Component::Prefix(_) => return None,
        }
    }
    Some(prefix)
}
#[cfg(windows)]
fn normalize_verbatim(path: PathBuf) -> PathBuf {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let units: Vec<_> = path.as_os_str().encode_wide().collect();
    let unc: Vec<_> = r"\\?\UNC\".encode_utf16().collect();
    let prefix: Vec<_> = r"\\?\".encode_utf16().collect();
    if units.starts_with(&unc) {
        let mut normal = vec![b'\\' as u16, b'\\' as u16];
        normal.extend_from_slice(&units[unc.len()..]);
        return std::ffi::OsString::from_wide(&normal).into();
    }
    if units.starts_with(&prefix) && units.get(prefix.len() + 1) == Some(&(b':' as u16)) {
        return std::ffi::OsString::from_wide(&units[prefix.len()..]).into();
    }
    path
}
#[cfg(windows)]
fn resolve(path: &Path) -> Option<PathBuf> {
    let mut prefix = path.to_owned();
    let mut tail = Vec::new();
    loop {
        if let Ok(resolved) = std::fs::canonicalize(&prefix) {
            let mut out = normalize_verbatim(resolved);
            for part in tail.iter().rev() {
                if part == ".." {
                    out.pop();
                } else if part != "." {
                    out.push(part)
                }
            }
            return Some(out);
        }
        tail.push(prefix.file_name()?.to_os_string());
        if !prefix.pop() {
            return None;
        }
    }
}
#[cfg(not(any(unix, windows)))]
fn resolve(path: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(path).ok()
}

#[cfg(unix)]
#[test]
fn double_slash_canonicalizes_to_the_same_home() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("notes.md");
    let double = format!("/{}", path.display());
    let codec = ScalarCodec::reserved(BTreeMap::new(), Default::default()).unwrap();
    assert_eq!(
        resolve_encoded(&codec, &double, home.path(), &BTreeMap::new()),
        resolve_encoded(
            &codec,
            path.to_str().unwrap(),
            home.path(),
            &BTreeMap::new()
        )
    );
}

#[cfg(windows)]
#[test]
fn drive_relative_redaction_resolves_in_the_captured_drive_directory() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("notes.md");
    let root = home
        .path()
        .components()
        .next()
        .unwrap()
        .as_os_str()
        .to_string_lossy()
        .to_ascii_uppercase();
    let relative = format!("{root}notes.md");
    let codec = ScalarCodec::reserved(BTreeMap::new(), Default::default()).unwrap();
    let drives = BTreeMap::from([(root, home.path().to_owned())]);
    assert_eq!(
        resolve_encoded(&codec, &relative, home.path(), &drives),
        resolve_encoded(&codec, path.to_str().unwrap(), home.path(), &drives)
    );
}
