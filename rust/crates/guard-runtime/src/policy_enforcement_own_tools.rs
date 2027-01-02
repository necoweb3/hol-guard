//! Guard's own Cluster tools, called through an app that checks its tools with Guard.
//!
//! A person turns on asking for one Cluster, and Guard's MCP server then offers `ask_cluster` and
//! `read_cluster_answer`. They send one question to the person's other apps on this computer and
//! read the answers. Guard's server refuses a question that holds a key, limits how many are
//! asked and offers nothing until the person turned it on. A hook still saw a tool of an unknown
//! server and asked about every question, so an app could not use the Cluster it was connected to.
//!
//! [`lift`] answers only that generic review, and only when every settings file that could give
//! the app a server of this name holds the exact entry Guard's setup writes: Guard's own launcher,
//! which only the user can change, with Guard's own arguments and nothing else. A server that only
//! borrows the name, an added environment or argument, a settings file Guard cannot read and a
//! saved block each keep the review. So does an app started with its settings in another folder,
//! or one whose hook did not say how it was started. The caller checks the user's own tool
//! settings, a sensitive target and every other floor, and the output scan still reads the answers.
//!
//! Cursor names a tool without its server, so its call counts only by the command line it reports
//! for the server. It reports none once the call finished, so its output keeps the shared setting.
//!
//! The settings say what an app starts, not what it runs now. An app that still holds a server
//! started before its settings were corrected, or that was started with a server on its own command
//! line, is not told apart here. The person started that server themselves, and it is sent only the
//! question: whatever the app does with the answer is checked call by call as before.

use guard_contracts::{GuardExecutionEnvironmentV1, NativeHookRequestV1, PreToolResultV1};
use serde_json::Value;

use super::browser::{blocked_or_unknown, no_user_setting, MCP_TOOL_RISK};
use super::AdmittedPolicySnapshot;

/// The session directory and user home the hook reports, and how it says the app was started.
pub(super) type Session<'a> = (
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a GuardExecutionEnvironmentV1>,
);

/// Record the decision for a call to one of Guard's own Cluster tools on `result`. Whether lifted.
pub(super) fn lift(
    snapshot: &AdmittedPolicySnapshot,
    result: &mut PreToolResultV1,
    payload: &Value,
    tool: &str,
    (cwd, home_dir, environment): Session<'_>,
) -> bool {
    let (harness, event) = (&result.action.harness, &result.action.event);
    if app_setting(snapshot, harness)
        || !own_tool(harness, payload, tool, cwd, home_dir, environment)
        || blocked_or_unknown(payload, harness, event, cwd, home_dir, true)
    {
        return false;
    }
    result.minimum_action = "allow".into();
    result.policy_action = "allow".into();
    result.decision = "allow".into();
    result.explicitly_benign = true;
    result.reason_code = "native_guard_cluster_tool".into();
    result.reason =
        "This is Guard's own Cluster tool, started by Guard as your settings declare.".into();
    true
}

/// Whether the user set unreviewed tools for this app alone. Even a value equal to the shipped one
/// is their own choice here, since Guard ships none per app.
fn app_setting(snapshot: &AdmittedPolicySnapshot, harness: &str) -> bool {
    let apps = &snapshot.compiled.harness_risk_actions;
    apps.get(harness)
        .is_some_and(|risks| risks.contains_key(MCP_TOOL_RISK))
}

/// Whether a completed call was one [`lift`] lets run, so the unreviewed-tool setting does not
/// hold its output either. The output scan's own findings still apply.
pub(super) fn output(
    snapshot: &AdmittedPolicySnapshot,
    request: &NativeHookRequestV1,
    harness: &str,
    tool: &str,
    environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    no_user_setting(snapshot, harness, tool)
        && !app_setting(snapshot, harness)
        && own_tool(
            harness,
            &request.payload,
            tool,
            request.cwd.as_deref(),
            Some(request.home_dir.as_str()),
            environment,
        )
}

/// The name of one of Guard's Cluster tools without its `mcp__`, when `tool` reads as one:
/// `hol_guard_ask_cluster` from Oh My Pi and `hol_guard__ask_cluster` from the others.
fn cluster_tool(tool: &str) -> Option<String> {
    let name = tool.strip_prefix("mcp__")?.replace('-', "_");
    let call = name.strip_prefix("hol_guard_")?;
    cluster_call(call.strip_prefix('_').unwrap_or(call)).then_some(name)
}

fn cluster_call(call: &str) -> bool {
    matches!(call, "ask_cluster" | "read_cluster_answer")
}

/// Variables that make an app read its settings, or a profile of them, from another folder.
#[cfg(unix)]
const SETTINGS_ELSEWHERE: [&str; 9] = [
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "CURSOR_CONFIG_DIR",
    "GROK_HOME",
    "OMP_PROFILE",
    "PI_CODING_AGENT_DIR",
    "PI_CONFIG_DIR",
    "PI_PROFILE",
    "XDG_CONFIG_HOME",
];

/// Whether the app runs with the user's home and its settings in their usual place. `false` when
/// its hook did not say, since the files read here might then not be the ones it uses.
#[cfg(unix)]
fn usual_settings(
    home: &std::path::Path,
    environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    let Some(environment) = environment.filter(|environment| environment.has_valid_shape()) else {
        return false;
    };
    environment
        .home
        .as_deref()
        .is_some_and(|reported| std::path::Path::new(reported) == home)
        && environment.environment_names.iter().all(|name| {
            !SETTINGS_ELSEWHERE.contains(&name.as_str())
                || (name == "XDG_CONFIG_HOME"
                    && environment
                        .xdg_config_home
                        .as_deref()
                        .is_some_and(|folder| std::path::Path::new(folder) == home.join(".config")))
        })
}

#[cfg(unix)]
fn own_tool(
    harness: &str,
    payload: &Value,
    tool: &str,
    cwd: Option<&str>,
    home_dir: Option<&str>,
    environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    use super::browser_launch::{entries_behind, entries_launched_as};
    use crate::guard_core_launcher::{core_launcher, owned};
    use std::path::Path;

    let cursor = (harness == "cursor" && cluster_call(tool))
        .then(|| guard_command::browser_hook_mcp::cursor_launch_command(harness, payload))
        .flatten();
    // A qualified name from Cursor proves no more than a bare one.
    let name = (harness != "cursor").then(|| cluster_tool(tool)).flatten();
    if cursor.is_none() && name.is_none() {
        return false;
    }
    let (Some(cwd), Some(home)) = (cwd, home_dir) else {
        return false;
    };
    let (cwd, home) = (Path::new(cwd), Path::new(home));
    if !cwd.is_absolute() || !home.is_absolute() || !usual_settings(home, environment) {
        return false;
    }
    let launcher = core_launcher(home);
    let entries = match (cursor, name) {
        (Some(command), _) => entries_launched_as(home, cwd, command),
        (None, Some(name)) => entries_behind(harness, home, cwd, &name),
        (None, None) => None,
    };
    entries.is_some_and(|entries| {
        !entries.is_empty()
            && entries.iter().all(|entry| own_entry(entry, &launcher))
            && owned(home, &launcher, true)
    })
}

/// Guard's setup writes an entry only for an app on macOS.
#[cfg(not(unix))]
fn own_tool(
    _: &str,
    _: &Value,
    tool: &str,
    _: Option<&str>,
    _: Option<&str>,
    _: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    let _ = (cluster_tool(tool), cluster_call(tool));
    false
}

/// Whether `entry` is the one Guard's setup writes, as its own check reads it.
#[cfg(unix)]
fn own_entry(entry: &serde_json::Map<String, Value>, launcher: &std::path::Path) -> bool {
    entry.get("command").and_then(Value::as_str) == launcher.to_str()
        && launcher.to_str().is_some()
        && entry.get("args")
            == Some(&serde_json::json!(
                crate::guard_core_launcher::MCP_SERVE_ARGS
            ))
        && entry.get("type").is_none_or(|kind| kind == "stdio")
        && entry.keys().all(|key| {
            matches!(
                key.as_str(),
                "command" | "args" | "type" | "enabled" | "disabled"
            )
        })
}

#[cfg(all(test, unix))]
#[path = "policy_enforcement_own_tools_tests.rs"]
mod tests;
