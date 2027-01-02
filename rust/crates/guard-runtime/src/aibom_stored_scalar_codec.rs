//! Injective scalar transport for raw stored row identities and native OS paths.
use guard_command::aibom_reporting::StoredExportError;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
fn surrogate(point: u32) -> bool {
    (0xd800..=0xdfff).contains(&point)
}
fn private(point: u32) -> bool {
    (0xe000..=0xf8ff).contains(&point)
        || (0xf0000..=0xffffd).contains(&point)
        || (0x100000..=0x10fffd).contains(&point)
}
fn unavailable() -> StoredExportError {
    StoredExportError::MetadataUnavailable
}
struct State {
    map: BTreeMap<u32, u32>,
    reserved: BTreeSet<u32>,
}
pub(crate) struct ScalarCodec {
    state: RefCell<State>,
}
impl ScalarCodec {
    pub(crate) fn reserved(
        map: BTreeMap<u32, u32>,
        reserved: BTreeSet<u32>,
    ) -> Result<Self, StoredExportError> {
        if map
            .iter()
            .any(|(k, v)| !private(*k) || !surrogate(*v) || reserved.contains(k))
            || reserved.iter().any(|v| !private(*v))
            || map.values().copied().collect::<BTreeSet<_>>().len() != map.len()
        {
            return Err(unavailable());
        }
        Ok(Self {
            state: RefCell::new(State { map, reserved }),
        })
    }
    pub(crate) fn mapping(&self) -> BTreeMap<u32, u32> {
        self.state.borrow().map.clone()
    }
    fn decoded(&self, text: &str) -> Vec<u32> {
        let state = self.state.borrow();
        text.chars()
            .map(|c| state.map.get(&(c as u32)).copied().unwrap_or(c as u32))
            .collect()
    }
    fn encode_point(&self, point: u32) -> Option<char> {
        let mut state = self.state.borrow_mut();
        if let Some((&key, _)) = state.map.iter().find(|(_, val)| **val == point) {
            return char::from_u32(key);
        }
        if !surrogate(point) && !state.map.contains_key(&point) {
            if private(point) {
                state.reserved.insert(point);
            }
            return char::from_u32(point);
        }
        let free = (0xe000..=0xf8ff)
            .chain(0xf0000..=0xffffd)
            .chain(0x100000..=0x10fffd)
            .find(|p| !state.reserved.contains(p) && !state.map.contains_key(p) && *p != point)?;
        state.map.insert(free, point);
        if private(point) {
            state.reserved.insert(point);
        }
        char::from_u32(free)
    }
    pub(crate) fn restore_json(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for point in self.decoded(text) {
            if surrogate(point) {
                out.push_str(&format!("\\u{point:04x}"))
            } else if let Some(ch) = char::from_u32(point) {
                out.push(ch)
            }
        }
        out
    }
    pub(crate) fn filesystem_path(
        &self,
        path: &Path,
    ) -> Result<Option<PathBuf>, StoredExportError> {
        let text = path.to_str().ok_or_else(unavailable)?;
        let points = self.decoded(text);
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let mut bytes = Vec::new();
            for point in points {
                if (0xdc80..=0xdcff).contains(&point) {
                    bytes.push((point - 0xdc00) as u8)
                } else if let Some(c) = char::from_u32(point) {
                    let mut buf = [0; 4];
                    bytes.extend(c.encode_utf8(&mut buf).as_bytes())
                } else {
                    return Ok(None);
                }
            }
            Ok(Some(std::ffi::OsString::from_vec(bytes).into()))
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            let mut units = Vec::new();
            for point in points {
                if surrogate(point) {
                    units.push(point as u16)
                } else if let Some(ch) = char::from_u32(point) {
                    let mut out = [0u16; 2];
                    units.extend(ch.encode_utf16(&mut out).iter().copied())
                } else {
                    return Ok(None);
                }
            }
            Ok(Some(std::ffi::OsString::from_wide(&units).into()))
        }
        #[cfg(not(any(unix, windows)))]
        {
            Ok(points
                .into_iter()
                .map(char::from_u32)
                .collect::<Option<String>>()
                .map(PathBuf::from))
        }
    }
    pub(crate) fn encoded_path(&self, path: &Path) -> Option<String> {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let mut bytes = path.as_os_str().as_bytes();
            let mut points = Vec::new();
            while !bytes.is_empty() {
                match std::str::from_utf8(bytes) {
                    Ok(text) => {
                        points.extend(text.chars().map(u32::from));
                        break;
                    }
                    Err(e) => {
                        let size = e.valid_up_to();
                        points.extend(
                            std::str::from_utf8(&bytes[..size])
                                .ok()?
                                .chars()
                                .map(u32::from),
                        );
                        points.push(0xdc00 + u32::from(bytes[size]));
                        bytes = &bytes[size + 1..];
                    }
                }
            }
            self.encode_points(&points)
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            let points: Vec<_> = char::decode_utf16(path.as_os_str().encode_wide())
                .map(|v| {
                    v.map(u32::from)
                        .unwrap_or_else(|e| u32::from(e.unpaired_surrogate()))
                })
                .collect();
            self.encode_points(&points)
        }
        #[cfg(not(any(unix, windows)))]
        {
            self.encode_points(&path.to_str()?.chars().map(u32::from).collect::<Vec<_>>())
        }
    }
    fn encode_points(&self, points: &[u32]) -> Option<String> {
        // Reserve genuine path scalars before allocating additional stand-ins.
        {
            let mut state = self.state.borrow_mut();
            for point in points.iter().copied().filter(|p| private(*p)) {
                state.reserved.insert(point);
            }
        }
        points.iter().map(|p| self.encode_point(*p)).collect()
    }
}
