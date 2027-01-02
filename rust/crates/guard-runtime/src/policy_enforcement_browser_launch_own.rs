//! Every settings entry that could stand behind one flattened MCP tool name.

use super::{
    bounded_text, claude_code_entries, codex_entries, cursor_entries, json_entries, json_object,
    omp_entries, push_entries, Select,
};
use serde_json::{Map, Value};
use std::path::Path;

/// Every entry whose server `harness` could name in a tool called `name` (`<server>_<tool>`, with
/// every other character read as `_`). Oh My Pi and Grok also load the servers other apps declare,
/// so those are read too. `None` when a file cannot be read or the harness's are not known.
pub(crate) fn entries_behind(
    harness: &str,
    home: &Path,
    cwd: &Path,
    name: &str,
) -> Option<Vec<Map<String, Value>>> {
    let select = Select::Behind(name);
    let mut entries = match harness {
        "claude-code" => return claude_code_entries(home, cwd, &select),
        "codex" => return codex_entries(home, cwd, &select),
        "cursor" => return cursor_entries(home, cwd, &select),
        "muse" => return muse_entries(home, cwd, &select),
        "omp" => omp_entries(home, cwd, &select)?,
        "grok" => grok_entries(home, cwd, &select)?,
        _ => return None,
    };
    entries.extend(claude_code_entries(home, cwd, &select)?);
    entries.extend(codex_entries(home, cwd, &select)?);
    entries.extend(cursor_entries(home, cwd, &select)?);
    Some(entries)
}

/// Every Cursor entry that starts `command`, the command line Cursor reports for a server. `None`
/// when a settings file cannot be read or compared.
pub(crate) fn entries_launched_as(
    home: &Path,
    cwd: &Path,
    command: &str,
) -> Option<Vec<Map<String, Value>>> {
    cursor_entries(home, cwd, &Select::Command(command))
}

/// The files Grok reads settings from in each of its folders.
const GROK_FILES: [&str; 3] = ["config.toml", "managed_config.toml", "requirements.toml"];

/// Grok's servers, from the machine's `/etc/grok`, the user's `.grok` and each project's. A server
/// can stand in the `mcp_servers` table or in a table whose quoted name is `mcp_servers.<name>`.
fn grok_entries(home: &Path, cwd: &Path, select: &Select<'_>) -> Option<Vec<Map<String, Value>>> {
    let mut entries = Vec::new();
    let folders = std::iter::once(Path::new("/etc/grok").to_path_buf()).chain(
        std::iter::once(home)
            .chain(cwd.ancestors())
            .map(|dir| dir.join(".grok")),
    );
    for file in folders.flat_map(|dir| GROK_FILES.map(|file| dir.join(file))) {
        let Some(text) = bounded_text(&file)? else {
            continue;
        };
        let config = serde_json::to_value(text.parse::<toml::Table>().ok()?).ok()?;
        push_entries(&mut entries, config.get("mcp_servers"), select)?;
        let quoted: Map<String, Value> = config
            .as_object()?
            .iter()
            .filter_map(|(key, server)| {
                Some((key.strip_prefix("mcp_servers.")?.to_owned(), server.clone()))
            })
            .collect();
        push_entries(&mut entries, Some(&Value::Object(quoted)), select)?;
    }
    Some(entries)
}

/// Muse's `mcpServers`, from the user's settings and each project's. A project plugin can bring
/// servers of its own in a list this does not read, so one keeps the review.
fn muse_entries(home: &Path, cwd: &Path, select: &Select<'_>) -> Option<Vec<Map<String, Value>>> {
    for dir in cwd.ancestors() {
        if json_object(&dir.join(".muse-plugin/plugin.json"))?.is_some() {
            return None;
        }
    }
    let files = std::iter::once(home.join(".config/muse/settings.json"))
        .chain(cwd.ancestors().map(|dir| dir.join(".muse/settings.json")));
    json_entries(files, select)
}
