//! A project's tests, its checks and builds, and a Python or Node script, run
//! read-only in this process on Windows.
//!
//! It asks what Guard's other Windows sink asks, in the same order: the
//! receipt for the call, a plan, that receipt again, and the receipt of what
//! the plan resolved (`plans`). Only when every answer names the same read-only
//! sandbox does anything start, and any other answer ends the call. A shape this
//! does not plan goes to that sink, which decides it from the beginning.

use std::cell::Cell;
use std::path::Path;

use guard_command::contained_program_kind::Kind;
use guard_command::pretool::{contained_wrapper_plan, generic::contained_target, PathContext};
use serde_json::{json, Map, Value};

use super::call::{path_text, Authority, Failure, Outcome};
use super::{failure_record, native, process, program, stop_after, NOT_BOXED};
use crate::windows_box::Shown;
use crate::windows_node_build::{PROFILE as BUILD_PROFILE, TOOL_PROFILE};
use crate::windows_node_test::{NODE_TEST_PROFILE, PROFILE as VITEST_PROFILE};
use crate::windows_pytest::PROFILE as PYTEST_PROFILE;
use crate::windows_readonly::{self, NODE_PROFILE, PROFILE};
use guard_command::contained_stage_clock::{self as clock, Stage};

#[path = "contained_workspace_sink_windows_plans.rs"]
mod plans;

const PACKAGE_PROFILE: &str = "package-test-readonly-v1";

/// A reason the resident gives and the read-only sandbox it requires.
pub(super) type Route = (&'static str, &'static str);

const ROUTES: [Route; 9] = [
    ("native_python_eval_readonly_containment_required", PROFILE),
    (
        "native_node_eval_readonly_containment_required",
        NODE_PROFILE,
    ),
    (
        "native_bun_eval_readonly_containment_required",
        NODE_PROFILE,
    ),
    (
        "native_vitest_readonly_containment_required",
        VITEST_PROFILE,
    ),
    (
        "native_node_test_readonly_containment_required",
        NODE_TEST_PROFILE,
    ),
    (
        "native_pytest_readonly_containment_required",
        PYTEST_PROFILE,
    ),
    (
        "native_node_tool_readonly_containment_required",
        TOOL_PROFILE,
    ),
    (
        "native_node_build_output_containment_required",
        BUILD_PROFILE,
    ),
    (
        "native_package_test_readonly_containment_required",
        PACKAGE_PROFILE,
    ),
];

/// The read-only sandbox `receipt` requires: a live denial, never an answer
/// that only watches.
pub(super) fn route(receipt: &Map<String, Value>) -> Option<Route> {
    let text = |name: &str| receipt.get(name).and_then(Value::as_str);
    if text("decision") != Some("deny")
        || text("policy_action") != Some("sandbox-required")
        || !matches!(receipt.get("observe_mode"), None | Some(Value::Bool(false)))
    {
        return None;
    }
    ROUTES.into_iter().find(|(reason, profile)| {
        text("reason_code") == Some(reason) && text("required_execution_profile") == Some(profile)
    })
}

/// The program `command` starts when it is the program `route` was given for
/// and nothing else: no folder change, setting, time limit, launcher,
/// redirect, filter or second command. A Python program typed into the
/// command (`python3 - <<'PY'`) is that program.
pub(super) fn direct(
    route: Route,
    command: &str,
    workspace: &str,
    home: &str,
) -> Option<Vec<String>> {
    let wrapped = contained_wrapper_plan(command, workspace, None, Some(home), None);
    if wrapped.plan.is_some()
        || wrapped.refusal.is_some()
        || wrapped.worktree_add.is_some()
        || wrapped.anchored_sibling_root.is_some()
        || wrapped.nested_project.is_some()
    {
        return None;
    }
    let context = PathContext {
        home_dir: Some(home),
        cwd: Some(workspace),
        ..Default::default()
    };
    if contained_target(command, context).is_some() {
        return None;
    }
    let (argv, None, kind) = program::plain_program(command).or_else(|| typed(command))? else {
        return None;
    };
    if kind != plans::kind(route) {
        return None;
    }
    // The reader takes `nohup`, `timeout 0` and their like off the front.
    let words = native("command_words", json!({ "command_text": command })).ok()?;
    (words == json!(argv)).then_some(argv)
}

/// The program a single Python heredoc holds, with nothing set in front of it.
fn typed(command: &str) -> Option<program::Program> {
    let (carried, program) = program::heredoc_program(command)?;
    carried.settings.is_empty().then_some(program)
}

/// The site of a call whose answer changed once it was planned.
const CHANGED: &str = "plain_receipt_mismatch";

/// Run the read-only call `route` names for `payload`.
pub(super) fn run(
    payload: &Map<String, Value>,
    authority: &Authority<'_>,
    receipt: &Map<String, Value>,
    route: Route,
    signals: &process::Signals,
    seen: &mut failure_record::Seen,
) -> Outcome<i32> {
    let elsewhere = || Failure::unauthorized_at(NOT_BOXED);
    let arguments = authority.arguments;
    let input = payload.get("tool_input").and_then(Value::as_object);
    let argv = input
        .filter(|input| !input.contains_key("cwd"))
        .and_then(|input| input.get("command"))
        .and_then(Value::as_str)
        .and_then(|command| {
            let home = path_text(&arguments.home).ok()?;
            direct(route, command, &authority.workspace, &home)
        })
        .ok_or_else(elsewhere)?;
    seen.kind = failure_record::kind(receipt);
    let launch = authorized(
        payload,
        &argv,
        &authority.workspace,
        route,
        signals.run_seconds,
        |asked| authority.authorize_as(Stage::SinkReceipt, asked),
    )
    .ok_or_else(elsewhere)??;
    failure_record::started(arguments, seen);
    // The runner times the program itself, once the project is copied, and
    // reports what it printed. This only ends a run that never got there.
    stop_after(
        signals
            .run_seconds
            .saturating_add(plans::copy_seconds(plans::kind(route))),
    )?;
    let started = Cell::new(false);
    let ended = windows_readonly::launch_to(
        &launch,
        &mut Shown::new(std::io::stdout()),
        &mut Shown::new(std::io::stderr()),
        &started,
    );
    if started.get() {
        signals.launching();
    }
    // That sink's runner ends with this code when it cannot start a run.
    ended.map_err(|error| Failure::with_exit(&error.reason_code, error.message, 2))
}

/// The runner's arguments for `argv`, once `ask` has named the sandbox again
/// for the call as it was sent, after planning, and for what the plan
/// resolved. `None` leaves a call this process does not plan to the sink that
/// follows it. Any other answer after the plan ends the call here.
fn authorized(
    payload: &Map<String, Value>,
    argv: &[String],
    workspace: &str,
    expected: Route,
    seconds: u64,
    mut ask: impl FnMut(&Map<String, Value>) -> Option<Map<String, Value>>,
) -> Option<Outcome<Vec<String>>> {
    let run = clock::time(Stage::Profile, || plans::plan(argv, workspace, expected))?;
    let (resolved, launch) = launch(&run.planned, run.route, seconds)?;
    let same = run
        .questions(payload, expected, workspace, &resolved)
        .iter()
        .all(|(asked, expected)| ask(asked).and_then(|receipt| route(&receipt)) == Some(*expected));
    Some(if same && run.outputs_stand() {
        Ok(launch)
    } else {
        Err(Failure::unauthorized_at(CHANGED))
    })
}

/// The resolved program and the runner's own arguments, when the plan is for
/// the sandbox `route` requires.
fn launch(planned: &Value, route: Route, seconds: u64) -> Option<(Vec<String>, Vec<String>)> {
    let plan = &planned["value"];
    let text = |name: &str| plan[name].as_str().map(str::to_owned);
    if plan["profile_version"] != route.1 || plan["backend"] != windows_readonly::BACKEND {
        return None;
    }
    let command: Vec<String> = serde_json::from_value(plan["command"].clone()).ok()?;
    let outputs: Vec<String> = match plan.get("output_roots") {
        None => Vec::new(),
        Some(roots) => serde_json::from_value(roots.clone()).ok()?,
    };
    // A build names the folders it writes, and nothing else names any.
    if command.is_empty() || outputs.is_empty() == (route.1 == BUILD_PROFILE) {
        return None;
    }
    let mut launch = vec![
        windows_readonly::COMMAND.to_owned(),
        "--workspace".to_owned(),
        text("workspace")?,
        "--cwd".to_owned(),
        text("cwd")?,
        "--timeout-seconds".to_owned(),
        seconds.to_string(),
    ];
    if route.1 != PROFILE {
        launch.extend(["--profile".to_owned(), route.1.to_owned()]);
    }
    for output in outputs {
        launch.extend(["--output".to_owned(), output]);
    }
    launch.push("--".to_owned());
    launch.extend(command.iter().cloned());
    Some((command, launch))
}

#[cfg(test)]
#[path = "contained_workspace_sink_windows_readonly_tests.rs"]
mod tests;
