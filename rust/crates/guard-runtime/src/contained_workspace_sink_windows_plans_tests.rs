//! Tests, checks, builds and typed Python programs that run in this process.
use super::*;
use crate::contained_workspace_sink::runs;
use crate::contained_workspace_sink::tests::{handed, names_the_other_sink, names_the_runtime};
use std::fs;

const HOME: &str = r"C:\guard\home";
const READS: &str = "require('fs').writeFileSync('left.txt', 'x'); console.log('read');\n";
const BUILDS: &str = "const fs = require('fs'); fs.mkdirSync('dist', { recursive: true });\n\
    fs.writeFileSync('dist/app.js', 'built'); fs.writeFileSync('left.txt', 'x');\n\
    console.log('read');\n";
const TYPED: &str = "python3 - <<'PY'\nprint('read')\nPY";

fn answer(route: Route) -> Map<String, Value> {
    json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": route.0,
        "required_execution_profile": route.1,
    })
    .as_object()
    .unwrap()
    .clone()
}

fn of(profile: &str) -> Route {
    ROUTES.into_iter().find(|route| route.1 == profile).unwrap()
}

/// A project whose tools print `read` and leave a file where they ran.
fn project(test_script: &str) -> (tempfile::TempDir, String) {
    let folder = tempfile::tempdir().unwrap();
    let root = windows_readonly::canonical(folder.path()).unwrap();
    for (name, text) in [
        ("node_modules/vitest/vitest.mjs", "import fs from 'node:fs';\nfs.writeFileSync('left.txt', 'x'); console.log('read');\n"),
        ("node_modules/typescript/bin/tsc", READS),
        ("node_modules/vite/bin/vite.js", BUILDS),
        ("test/sum.test.js", "const fs = require('fs'); fs.writeFileSync('left.txt', 'x');\nrequire('node:test')('read', () => {});\n"),
    ] {
        let placed = root.join(name);
        fs::create_dir_all(placed.parent().unwrap()).unwrap();
        fs::write(placed, text).unwrap();
    }
    let manifest = json!({ "scripts": { "test": test_script } }).to_string();
    fs::write(root.join("package.json"), manifest).unwrap();
    let text = root.to_str().unwrap().to_owned();
    (folder, text)
}

/// Each call, the sandbox its receipt names, and the sandbox every question
/// after the plan has to name.
fn calls() -> Vec<(&'static str, &'static str, Route, Vec<Route>)> {
    let (vitest, node, tool) = (of(VITEST_PROFILE), of(NODE_TEST_PROFILE), of(TOOL_PROFILE));
    let (build, package) = (of(BUILD_PROFILE), of(PACKAGE_PROFILE));
    vec![
        ("", "npx vitest run", vitest, vec![vitest; 2]),
        ("", "node --test", node, vec![node; 2]),
        ("", "npx tsc --noEmit", tool, vec![tool; 2]),
        ("", "npx vite build", build, vec![build; 2]),
        (
            "vitest run",
            "npm test",
            package,
            vec![package, vitest, vitest],
        ),
        (
            "node --test",
            "npm test",
            package,
            vec![package, node, node],
        ),
        (
            "tsc --noEmit",
            "npm test",
            package,
            vec![package, tool, tool],
        ),
    ]
}

/// What `authorized` gives: the launch, its refusal, or no plan at all.
type Launch = Option<Outcome<Vec<String>>>;

/// Whether `name` is on `PATH`. A hosted runner has each program these tests
/// start, so there a missing one fails the test instead of skipping it.
fn installed(name: &str) -> bool {
    let found = std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|folder| folder.join(name).is_file()));
    assert!(found || !hosted(), "{name} is not on PATH");
    found
}

fn hosted() -> bool {
    std::env::var_os("GITHUB_ACTIONS").is_some()
}

/// The refusal that ends a planned call, and is not handed to another sink.
fn refused(launch: Launch) -> bool {
    matches!(launch, Some(Err(failure)) if failure.site == Some(CHANGED))
}

/// The run planned for `command`, asked about with `answers` in turn, and
/// what was asked.
fn asked(
    command: &str,
    workspace: &str,
    expected: Route,
    answers: &[Option<Route>],
) -> (Launch, Vec<Map<String, Value>>) {
    let argv = direct(expected, command, workspace, HOME).expect(command);
    let payload = json!({ "tool_name": "Bash", "tool_input": { "command": command } });
    let (mut seen, mut answers) = (Vec::new(), answers.iter());
    let launch = authorized(
        payload.as_object().unwrap(),
        &argv,
        workspace,
        expected,
        60,
        |call| {
            seen.push(call.clone());
            answers.next().copied().flatten().map(answer)
        },
    );
    (launch, seen)
}

fn launched(launch: &[String]) -> (i32, String, String) {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = windows_readonly::launch_to(
        launch,
        &mut Shown::new(&mut stdout),
        &mut Shown::new(&mut stderr),
        &Cell::new(false),
    )
    .unwrap();
    let text = |bytes: Vec<u8>| String::from_utf8_lossy(&bytes).into_owned();
    (code, text(stdout), text(stderr))
}

/// The hook names the runtime for each of these on its own, and Guard's other
/// sink once anything stands around it or the receipt is for another kind.
#[test]
fn each_kind_on_its_own_is_handed_to_the_runtime() {
    let python = (TYPED, of(PROFILE));
    let pytest = ("pytest -q", of(PYTEST_PROFILE));
    let calls = calls();
    for (command, expected) in calls
        .iter()
        .map(|(_, command, expected, _)| (*command, *expected))
        .chain([python, pytest])
    {
        let (_folder, workspace) = project("vitest run");
        let taken = |route: Route, command: &str| {
            let input = json!({ "command": command });
            let receipt = Value::Object(answer(route));
            runs(&receipt, input.as_object().unwrap(), &workspace, HOME)
        };
        assert!(taken(expected, command), "{command}");
        for around in [
            format!("cd test && {command}"),
            format!("timeout 0 {command}"),
            format!("CI=1 {command}"),
            format!("nohup {command}"),
        ] {
            assert!(!taken(expected, &around), "{around}");
        }
        for other in ROUTES {
            let same = kind(other) == kind(expected);
            assert_eq!(taken(other, command), same, "{command} under {}", other.0);
        }
        let receipt = Value::Object(answer(expected));
        let folder = Path::new(&workspace);
        names_the_runtime(handed(folder, receipt.clone(), command));
        let filtered = if command == TYPED {
            command.replacen('\n', " | tail -5\n", 1)
        } else {
            format!("{command} | tail -5")
        };
        names_the_other_sink(handed(folder, receipt, &filtered));
    }
}

/// Every answer after the plan has to name the sandbox it was planned for,
/// and only then does the run start. What it leaves in the project goes with
/// its copy, except in the folder a build names.
#[test]
fn a_changed_answer_starts_nothing_and_the_same_ones_run() {
    if !installed("node.exe") {
        eprintln!("skipped: no node.exe on PATH");
        return;
    }
    for (script, command, expected, answers) in calls() {
        let (_folder, workspace) = project(script);
        let same: Vec<_> = answers.iter().copied().map(Some).collect();
        let (launch, seen) = asked(command, &workspace, expected, &same);
        let launch = launch
            .unwrap_or_else(|| panic!("{command} ({script}) was not planned"))
            .unwrap_or_else(|failure| panic!("{command} ({script}) was refused: {failure:?}"));
        assert_eq!(seen.len(), answers.len(), "{command} ({script})");
        assert_eq!(seen[0]["tool_input"]["command"], json!(command));
        if !script.is_empty() {
            assert_eq!(seen[1]["tool_input"]["command"], json!(script));
        }
        let last = seen.last().unwrap();
        let resolved = last["tool_input"]["command"].as_str().unwrap();
        assert!(resolved.contains("node.exe"), "{resolved}");
        let folder = last.get("cwd").and_then(Value::as_str);
        let vitest = answers.last() == Some(&of(VITEST_PROFILE));
        assert_eq!(folder, vitest.then_some(workspace.as_str()));

        for at in 0..same.len() {
            for changed in [None, Some(ROUTES[0])] {
                let mut answers = same.clone();
                answers[at] = changed;
                let (launch, _) = asked(command, &workspace, expected, &answers);
                assert!(refused(launch), "{command} ({script}), answer {at}");
            }
        }

        let (code, stdout, stderr) = launched(&launch);
        assert_eq!(code, 0, "{command} ({script}): {stdout}{stderr}");
        assert!(stdout.contains("read"), "{command} ({script}): {stdout}");
        let root = Path::new(&workspace);
        assert!(!root.join("left.txt").exists(), "{command} ({script})");
        let built = expected == of(BUILD_PROFILE);
        assert_eq!(root.join("dist/app.js").exists(), built, "{command}");
    }
}

/// A receipt for the read-only tools never starts a build, nor the reverse,
/// and a package script that builds is Guard's other sink's.
#[test]
fn a_build_and_a_check_are_never_taken_for_each_other() {
    if !installed("node.exe") {
        eprintln!("skipped: no node.exe on PATH");
        return;
    }
    let (_folder, workspace) = project("vite build");
    for (command, expected) in [
        ("npx vite build", of(TOOL_PROFILE)),
        ("npx tsc --noEmit", of(BUILD_PROFILE)),
        ("npm test", of(PACKAGE_PROFILE)),
    ] {
        let (launch, seen) = asked(command, &workspace, expected, &[Some(expected); 3]);
        assert!(launch.is_none() && seen.is_empty(), "{command}");
    }
}

/// A package manager walks up to the nearest manifest and runs there, so a
/// folder without one is left to the sink that follows it.
#[test]
fn a_package_script_of_another_folder_is_left_alone() {
    let (_folder, workspace) = project("node --test");
    let inner = Path::new(&workspace).join("test");
    let words = ["npm".to_owned(), "test".to_owned()];
    assert!(plan(&words, inner.to_str().unwrap(), of(PACKAGE_PROFILE)).is_none());
}

/// A program typed into the command is asked about as it was sent, and then
/// as the inline program it holds.
#[test]
fn a_typed_python_program_runs_as_the_one_it_holds() {
    let (_folder, workspace) = project("");
    let python = of(PROFILE);
    let (launch, seen) = asked(TYPED, &workspace, python, &[Some(python); 2]);
    let Some(Ok(launch)) = launch else {
        assert!(!hosted(), "no Python the sandbox may start");
        eprintln!("skipped: no Python the sandbox may start");
        return;
    };
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0]["tool_input"]["command"], json!(TYPED));
    let resolved = seen[1]["tool_input"]["command"].as_str().unwrap();
    assert!(
        resolved.contains(".exe") && resolved.contains("print("),
        "{resolved}"
    );
    let (code, stdout, stderr) = launched(&launch);
    assert_eq!((code, stdout.trim()), (0, "read"), "{stderr}");
    for answers in [[None, Some(python)], [Some(python), None]] {
        assert!(refused(asked(TYPED, &workspace, python, &answers).0));
    }
}
