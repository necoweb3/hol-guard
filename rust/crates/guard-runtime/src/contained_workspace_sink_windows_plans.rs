//! What a read-only test, build or script run on Windows starts, and what has
//! to be asked about it first.
//!
//! Each kind is planned by the planner Guard's other Windows sink plans it
//! with, and asked about again the way that sink asks: a package manager's
//! own test script as the runner it spells, and every program but pytest as
//! the one its plan resolved.

use guard_command::contained_argv::planned_route_argv;

use super::*;

/// The run `plan` read, before anything is asked.
pub(super) struct Run {
    /// The planner's answer. A build's folders are in `output_roots`.
    pub(super) planned: Value,
    /// The sandbox the run itself requires.
    pub(super) route: Route,
    kind: Kind,
    /// The runner a package manager's test script spells.
    script: Option<Vec<String>>,
}

/// The kind of run that requires `route`.
pub(super) fn kind(route: Route) -> Kind {
    match route.1 {
        VITEST_PROFILE => Kind::Vitest,
        NODE_TEST_PROFILE => Kind::NodeTest,
        PYTEST_PROFILE => Kind::Pytest,
        TOOL_PROFILE | BUILD_PROFILE => Kind::NodeTool,
        PACKAGE_PROFILE => Kind::Package,
        _ => Kind::Eval,
    }
}

/// How long copying the project, and its packages for a test or a build, may
/// take on top of the program's own limit.
pub(super) fn copy_seconds(kind: Kind) -> u64 {
    match kind {
        Kind::Eval => 60,
        _ => 120,
    }
}

/// Plan the program `argv`, which `expected` lets run read-only in `workspace`.
pub(super) fn plan(argv: &[String], workspace: &str, expected: Route) -> Option<Run> {
    if kind(expected) != Kind::Package {
        return planned(argv, workspace, expected, None);
    }
    // The script runs from the folder of its manifest. The Windows reader
    // answers only for a manifest in this very folder.
    let input = json!({ "command": argv, "workspace": workspace, "cwd": workspace });
    let script = program::strings(native("package_test_command", input).ok()?)?;
    let profile = match program::kind(&script)? {
        Kind::Vitest => VITEST_PROFILE,
        Kind::NodeTest => NODE_TEST_PROFILE,
        Kind::NodeTool => TOOL_PROFILE,
        _ => return None,
    };
    let route = ROUTES.into_iter().find(|route| route.1 == profile)?;
    planned(&script, workspace, route, Some(script.clone()))
}

fn planned(
    argv: &[String],
    workspace: &str,
    route: Route,
    script: Option<Vec<String>>,
) -> Option<Run> {
    let kind = kind(route);
    let input = json!({ "command": argv, "workspace": workspace, "cwd": workspace });
    let plan = match kind {
        Kind::Eval => native("prepare_inline", input),
        Kind::Vitest => native("prepare_vitest", input),
        Kind::NodeTest => native("prepare_node", input),
        Kind::Pytest => {
            let mut input = input;
            input["read_only_workspace"] = json!(true);
            native("prepare", input)
        }
        Kind::NodeTool => return tool(argv, workspace, route, script),
        Kind::Git | Kind::Package => return None,
    };
    Some(Run {
        planned: json!({ "value": plan.ok()? }),
        route,
        kind,
        script,
    })
}

/// A linter, a type check or a build, whose route names the tool and how it
/// was asked to run.
fn tool(
    argv: &[String],
    workspace: &str,
    route: Route,
    script: Option<Vec<String>>,
) -> Option<Run> {
    let argv = native("normalized_command", json!({ "command": argv })).ok()?;
    let read = native(
        "node_tool_route_resolved",
        json!({ "command": argv, "workspace": workspace, "cwd": workspace }),
    )
    .ok()?;
    let builds = match read["mode"].as_str()? {
        "build" => true,
        "report" => false,
        _ => return None,
    };
    if read["kind"] != "tool" || builds != (route.1 == BUILD_PROFILE) {
        return None;
    }
    // `bunx --cwd app tsc` names the folder the tool starts in. The planner
    // refuses one outside the workspace.
    let cwd = match &read["directory"] {
        Value::Null => Path::new(workspace).to_path_buf(),
        directory => Path::new(workspace).join(directory.as_str()?),
    };
    let entry = match &read["expected_entry"] {
        Value::Null => Value::Null,
        entry => json!(entry.as_str()?.replace('\\', "/")),
    };
    let mut plan = native(
        "prepare_node_build",
        json!({
            "workspace": workspace,
            "cwd": path_text(&cwd).ok()?,
            "tool": read["name"].as_str()?,
            "runtime_arguments": read["runtime_arguments"],
            "arguments": read["arguments"],
            "expected_entry": entry,
        }),
    )
    .ok()?;
    if builds {
        let root = native(
            "node_build_output_root",
            json!({
                "arguments": read["arguments"],
                "workspace": plan["workspace"],
                "cwd": plan["cwd"],
            }),
        )
        .ok()?;
        plan["output_roots"] = json!([root.as_str()?]);
    }
    Some(Run {
        planned: json!({ "value": plan }),
        route,
        kind: Kind::NodeTool,
        script,
    })
}

impl Run {
    /// Every question `payload` has to draw the same answer to before the
    /// program `resolved` starts, and the sandbox each answer has to name.
    pub(super) fn questions(
        &self,
        payload: &Map<String, Value>,
        expected: Route,
        workspace: &str,
        resolved: &[String],
    ) -> Vec<(Map<String, Value>, Route)> {
        let mut questions = vec![(payload.clone(), expected)];
        if let Some(script) = &self.script {
            questions.push((with_command(payload, script), self.route));
        }
        match self.kind {
            Kind::Eval | Kind::NodeTest => {
                let command = planned_route_argv(resolved);
                questions.push((with_command(payload, &command), self.route));
            }
            Kind::NodeTool => questions.push((with_command(payload, resolved), self.route)),
            // Asked from every folder the run touches, so that choosing one
            // cannot shed what the other denies.
            Kind::Vitest => {
                let cwd = self.planned["value"]["cwd"].as_str().unwrap_or(workspace);
                let mut folders = vec![workspace];
                if cwd != workspace {
                    folders.push(cwd);
                }
                for folder in folders {
                    let mut asked = with_command(payload, resolved);
                    asked.insert("cwd".to_owned(), json!(folder));
                    questions.push((asked, self.route));
                }
            }
            // The plan proves its own interpreter.
            Kind::Pytest | Kind::Git | Kind::Package => {}
        }
        questions
    }

    /// Whether a build may still write each folder it was planned to.
    pub(super) fn outputs_stand(&self) -> bool {
        let plan = &self.planned["value"];
        let Some(roots) = plan["output_roots"].as_array() else {
            return true;
        };
        roots.iter().all(|root| {
            let asked = json!({
                "path": root,
                "workspace": plan["workspace"],
                "cwd": plan["cwd"],
                "arguments": plan["command"],
            });
            native("node_build_output_admissible", asked).is_ok_and(|answer| answer == json!(true))
        })
    }
}

/// `payload` asking about `command` instead, as the other sink spells it.
fn with_command(payload: &Map<String, Value>, command: &[String]) -> Map<String, Value> {
    let mut asked = payload.clone();
    if let Some(Value::Object(input)) = asked.get_mut("tool_input") {
        input.insert(
            "command".to_owned(),
            Value::String(crate::mcp_proxy_shlex::join(command)),
        );
    }
    asked
}

#[cfg(test)]
#[path = "contained_workspace_sink_windows_plans_tests.rs"]
mod tests;
