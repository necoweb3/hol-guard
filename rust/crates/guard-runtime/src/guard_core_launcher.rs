//! The stable launcher the Desktop app installs for Guard, and who may change it.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The arguments Guard's Cluster setup gives an app to start Guard's MCP server.
pub(crate) const MCP_SERVE_ARGS: [&str; 3] = ["mcp", "serve", "--stdio"];

/// Where the macOS Desktop app keeps the launcher below `home`.
pub(crate) fn core_launcher(home: &Path) -> PathBuf {
    home.join("Library/Application Support/org.hol.guard.desktop/core/current-hol-guard")
}

/// Require an existing private tree with no redirected components: `path` and every folder between
/// it and `home` belong to the user, and nobody else can write to them. Only a final file that is
/// not `executable` may be absent.
pub(crate) fn owned(home: &Path, path: &Path, executable: bool) -> bool {
    let Ok(root) = home.metadata() else {
        return false;
    };
    if !home.is_absolute()
        || home.canonicalize().as_deref().ok() != Some(home)
        || root.uid() != nix::unistd::Uid::effective().as_raw()
        || root.mode() & 0o022 != 0
    {
        return false;
    }
    path.ancestors()
        .take_while(|p| *p != home)
        .all(|p| match p.symlink_metadata() {
            Ok(m) if m.uid() == root.uid() && m.mode() & 0o022 == 0 => {
                if p == path {
                    m.is_file() && m.nlink() == 1 && (!executable || m.mode() & 0o100 != 0)
                } else {
                    m.is_dir()
                }
            }
            Err(e) => !executable && p == path && e.kind() == std::io::ErrorKind::NotFound,
            _ => false,
        })
}
