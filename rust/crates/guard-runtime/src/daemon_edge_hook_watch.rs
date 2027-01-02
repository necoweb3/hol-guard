//! Whether a tool call goes on although the daemon could not review it.
//!
//! In Watch Guard only records what an app does, so a reviewed call goes on
//! whatever the review found, and a hook bridge whose daemon never answered
//! lets the call go on too (`hook_watch_posture`). A daemon that answers, but
//! only to say it is still starting or ran out of time, reached no verdict
//! either. A refusal there stops an app Guard was told not to stop, and the
//! agent spends its next turns on retries.

use std::path::Path;

use guard_command::browser_hook_mcp::hook_browser_mcp_call;
use guard_command::harness_identity::canonical_harness_id;
use serde_json::{json, Map, Value};

use super::envelopes::{refusal, STARTUP_TRANSIENT_CODES};
use super::payload_reference;
use crate::codex_hook_bridge::recovery::daemon_recovery;
use crate::hook_payload_facts_op::names_only_tool_calls;
use crate::hook_policy_admission_op::{clears_by_waiting, error_name};
use crate::hook_watch_posture::{harness_in_watch, set_to_watch};

/// The apps whose hook reads an empty answer as "no opinion", which leaves
/// the call to the app's own permission flow. The others keep the refusal.
const EMPTY_ANSWER_GOES_ON: [&str; 2] = ["claude-code", "codex"];

/// `refused`, or no opinion when Guard only watches `harness` and `code` says
/// the daemon did not get to review the call. A recovery command keeps its
/// answer: Claude Code's already allows or explains it, and Codex's bridge
/// looks for the refusal's code before it lets the command run.
pub(super) fn unless_watched(
    guard_home: &Path,
    harness: &str,
    payload: &Map<String, Value>,
    (code, refused): (&str, Value),
) -> Value {
    if goes_on(guard_home, harness, code)
        && names_only_tool_calls(payload)
        && !may_be_held(harness, payload)
        && !is_recovery(payload)
    {
        json!({})
    } else {
        refused
    }
}

/// `reply`, the answer to `refused`, which a step before the review raised, or
/// what a watched app gets instead.
///
/// Every failure to publish the policy lets the call go on: whatever broke,
/// Guard was told not to stop this app. One that waiting is not known to clear
/// may need a repair, so the answer warns about it. A starting daemon has not
/// had its chance to publish yet and says nothing.
pub(super) fn unless_watched_unprepared(
    guard_home: &Path,
    harness: &str,
    payload: &Map<String, Value>,
    (refused, reply): (&Value, Value),
    starting: bool,
) -> Value {
    let code = refusal(refused).map_or("", |(_, code)| code);
    // A reply that stops nothing already needs no Watch, and claims none.
    if reply == json!({}) {
        return reply;
    }
    let answer = unless_watched(guard_home, harness, payload, (code, reply));
    let lasting = refused["policy_failure"]
        .as_object()
        .filter(|state| !starting && !clears_by_waiting(state));
    match lasting {
        Some(state) if answer == json!({}) => json!({"systemMessage": warning(state)}),
        _ => answer,
    }
}

fn warning(state: &Map<String, Value>) -> String {
    let named = error_name(state).map_or_else(String::new, |code| format!(" ({code})"));
    format!("HOL Guard is only watching this app, so this action went on, but Guard could not review it: its policy could not be prepared{named}. If this keeps appearing, run `hol-guard doctor` in a terminal.")
}

/// Whether `payload` runs one of Guard's own recovery commands.
fn is_recovery(payload: &Map<String, Value>) -> bool {
    serde_json::to_string(payload).map_or(true, |data| daemon_recovery(&data).is_some())
}

/// Whether a tool call of `harness` goes on after the daemon failed to review
/// it for the reason `code`.
///
/// Only a reason that says "not yet" qualifies. A lasting fault, such as a
/// Guard home mismatch, is refused in Watch as well.
fn goes_on(guard_home: &Path, harness: &str, code: &str) -> bool {
    let harness = canonical_harness_id(harness).unwrap_or(harness);
    if !EMPTY_ANSWER_GOES_ON.contains(&harness) || !STARTUP_TRANSIENT_CODES.contains(&code) {
        return false;
    }
    harness_in_watch(guard_home, harness) && set_to_watch(guard_home, harness)
}

/// Whether a Stop or a Pause of the browser may hold this call. Both are the
/// user's own order and hold in Watch too, but only a review looks them up. A
/// payload that is not in the request, or that does not say which tool gets
/// which input, may be one as well.
fn may_be_held(harness: &str, payload: &Map<String, Value>) -> bool {
    payload_reference(payload) != Ok(None)
        || !names_its_call(payload)
        || hook_browser_mcp_call(harness, &Value::Object(payload.clone())).is_some()
}

/// Whether `payload` names a tool, and gives it an object as its input where
/// it gives it one. The browser check answers "no browser" for anything else.
fn names_its_call(payload: &Map<String, Value>) -> bool {
    let given = |keys: [&'static str; 2]| keys.into_iter().filter_map(|key| payload.get(key));
    let named = |name: &Value| name.as_str().is_some_and(|name| !name.trim().is_empty());
    given(["tool_name", "toolName"]).next().is_some()
        && given(["tool_name", "toolName"]).all(named)
        && given(["tool_input", "toolInput"]).all(Value::is_object)
}

#[cfg(test)]
#[path = "daemon_edge_hook_watch_tests.rs"]
mod tests;
