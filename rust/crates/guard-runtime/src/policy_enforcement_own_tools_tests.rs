//! Guard's own Cluster tools run only as the entry Guard's setup wrote starts them.

use super::super::tests::{generic_result, policy, post_request, snapshot};
use super::super::*;
use crate::guard_core_launcher::core_launcher;
use guard_command::browser_guard_origin::scope_call_guard_home;
use guard_contracts::{
    GuardHookPayloadKindV2, HookReviewResponseV1, PreToolActionTypeV1, PreToolOperationV1,
};
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const ROUTINE: &str = "native_guard_cluster_tool";
/// The name each app gives the tool in its hook. Cursor and Grok's dispatcher have their own tests.
const APPS: [(&str, &str); 5] = [
    ("claude-code", "mcp__hol-guard__ask_cluster"),
    ("codex", "mcp__hol_guard__ask_cluster"),
    ("omp", "mcp__hol_guard_ask_cluster"),
    ("grok", "mcp__hol-guard__ask_cluster"),
    ("muse", "mcp__hol-guard__ask_cluster"),
];

struct Home {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("home");
        let path = dir.path().canonicalize().expect("canonical");
        let home = Self { _dir: dir, path };
        home.write_path(&core_launcher(&home.path), "#!/bin/sh\n", 0o700);
        std::fs::create_dir(home.path.join("project")).expect("project");
        home
    }

    fn write_path(&self, path: &Path, text: &str, mode: u32) {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("folders");
        for dir in path.ancestors().skip(1).take_while(|p| *p != self.path) {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).expect("mode");
        }
        std::fs::write(path, text).expect("file");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("mode");
    }

    fn entry(&self) -> Value {
        json!({
            "command": core_launcher(&self.path).to_str().expect("printable"),
            "args": ["mcp", "serve", "--stdio"],
        })
    }

    /// Declare `entry` as server `name` where Guard's setup writes it for `app`.
    fn declare(&self, app: &str, name: &str, entry: &Value) {
        let (file, key) = match app {
            "claude-code" => (".claude.json", "mcpServers"),
            "codex" => (".codex/config.toml", "mcp_servers"),
            "cursor" => (".cursor/mcp.json", "mcpServers"),
            "omp" => (".omp/agent/mcp.json", "mcpServers"),
            "grok" => (".grok/config.toml", "mcp_servers"),
            "muse" => (".config/muse/settings.json", "mcpServers"),
            _ => panic!("unknown app"),
        };
        let document = json!({ key: { name: entry } });
        let text = if file.ends_with(".toml") {
            toml::to_string(&document).expect("toml")
        } else {
            document.to_string()
        };
        self.write_path(&self.path.join(file), &text, 0o600);
    }

    fn decide(&self, app: &str, tool: &str) -> PreToolResultV1 {
        self.decide_with(app, tool, |_| {})
    }

    fn decide_with(
        &self,
        app: &str,
        tool: &str,
        change: impl FnOnce(&mut guard_policy_snapshot::EffectiveNativePolicyV3),
    ) -> PreToolResultV1 {
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": {"text": "Which test is slowest?"},
        });
        self.decide_call(app, &payload, &self.environment(), change)
    }

    /// How the app's hook says it was started, with its settings in their usual place.
    fn environment(&self) -> Value {
        json!({
            "path": "/usr/bin",
            "environment_names": ["HOME", "PATH"],
            "environment_digest": "0".repeat(64),
            "home": self.path.to_str().expect("printable"),
        })
    }

    fn decide_call(
        &self,
        app: &str,
        payload: &Value,
        environment: &Value,
        change: impl FnOnce(&mut guard_policy_snapshot::EffectiveNativePolicyV3),
    ) -> PreToolResultV1 {
        let guard_home = self.path.join(".hol-guard");
        let _home = scope_call_guard_home(guard_home.to_str());
        let mut effective = policy("allow");
        effective
            .risk_actions
            .insert("mcp_dangerous_tool".into(), "require-reapproval".into());
        change(&mut effective);
        let mut result = generic_result("review");
        result.action.harness = app.into();
        result.action.action_type = PreToolActionTypeV1::McpTool;
        result.action.operation = PreToolOperationV1::Call;
        result.reason_code = "native_mcp_tool_review".into();
        let envelope: guard_contracts::GuardHookEnvelopeV2 = serde_json::from_value(json!({
            "schema": "guard-hook-envelope.v2",
            "harness": app,
            "event": "PreToolUse",
            "raw_payload": payload,
            "policy_generation": 0,
            "policy_snapshot": {},
            "source": {
                "home_dir": self.path.to_str().expect("printable"),
                "guard_home": guard_home.to_str().expect("printable"),
                "cwd": self.path.join("project").to_str().expect("printable"),
                "execution_environment": environment,
            },
        }))
        .expect("envelope");
        let admitted = AdmittedPolicySnapshot::new(snapshot(effective)).expect("snapshot");
        apply_pre_tool_policy_for_hook(&admitted, &envelope, result).expect("decision")
    }

    fn output(&self, tool: &str, environment: &Value) -> String {
        let mut effective = policy("allow");
        effective
            .risk_actions
            .insert("mcp_dangerous_tool".into(), "require-reapproval".into());
        let mut request = post_request(json!({
            "hook_event_name": "PostToolUse",
            "tool_name": tool,
            "tool_input": {"text": "Which test is slowest?"},
            "tool_response": [{"type": "text", "text": "The parser test."}],
        }));
        request.cwd = self.path.join("project").to_str().map(str::to_owned);
        request.home_dir = self.path.to_str().expect("printable").into();
        let environment = serde_json::from_value(environment.clone()).expect("environment");
        apply_post_tool_policy_for_hook(
            &AdmittedPolicySnapshot::new(snapshot(effective)).expect("snapshot"),
            &request,
            GuardHookPayloadKindV2::Inline,
            HookReviewResponseV1::allow("output_scan_allow"),
            None,
            false,
            Some(&environment),
        )
        .expect("output")
        .decision
    }
}

fn held(result: &PreToolResultV1) -> bool {
    result.reason_code != ROUTINE && result.minimum_action != "allow" && result.decision == "deny"
}

#[test]
fn an_app_asks_the_cluster_through_the_entry_guard_wrote() {
    for (app, ask) in APPS {
        let home = Home::new();
        assert!(held(&home.decide(app, ask)), "{app} declares nothing");
        home.declare(app, "hol-guard", &home.entry());
        for tool in [
            ask.to_owned(),
            ask.replace("ask_cluster", "read_cluster_answer"),
        ] {
            let quiet = home.decide(app, &tool);
            assert_eq!(quiet.reason_code, ROUTINE, "{app} {tool}");
            assert_eq!(quiet.minimum_action, "allow", "{app} {tool}");
        }
        // Another tool of the same server is not one of the two.
        let other = ask.replace("ask_cluster", "run_command");
        assert!(held(&home.decide(app, &other)), "{app} {other}");
    }
}

#[test]
fn a_server_that_only_borrows_the_name_keeps_the_review() {
    for (app, ask) in APPS {
        let home = Home::new();
        let mut other_program = home.entry();
        other_program["command"] = json!("/usr/local/bin/other-tool");
        let mut more_arguments = home.entry();
        more_arguments["args"] = json!(["mcp", "serve", "--stdio", "--guard-home", "elsewhere"]);
        let mut environment = home.entry();
        environment["env"] = json!({"HOL_GUARD_HOME": "elsewhere"});
        for entry in [other_program, more_arguments, environment] {
            home.declare(app, "hol-guard", &entry);
            assert!(held(&home.decide(app, ask)), "{app} {entry}");
        }
    }
}

#[test]
fn every_entry_that_could_answer_the_name_must_be_guards() {
    let other = json!({"command": "/usr/local/bin/other-tool", "args": []});
    // A project can declare a server of the same name.
    let home = Home::new();
    home.declare("claude-code", "hol-guard", &home.entry());
    let project = json!({"mcpServers": {"hol-guard": other}});
    home.write_path(
        &home.path.join("project/.mcp.json"),
        &project.to_string(),
        0o600,
    );
    assert!(held(
        &home.decide("claude-code", "mcp__hol-guard__ask_cluster")
    ));

    // Oh My Pi also loads other apps' servers, and its tool name does not say where the server's
    // name ends.
    for (app, name) in [
        ("claude-code", "hol-guard"),
        ("codex", "hol_guard"),
        ("omp", "hol"),
        ("cursor", "hol-guard-ask"),
    ] {
        let home = Home::new();
        home.declare("omp", "hol-guard", &home.entry());
        assert_eq!(
            home.decide("omp", "mcp__hol_guard_ask_cluster").reason_code,
            ROUTINE
        );
        if app == "omp" {
            let both = json!({"mcpServers": {"hol-guard": home.entry(), name: other}});
            home.write_path(
                &home.path.join(".omp/agent/mcp.json"),
                &both.to_string(),
                0o600,
            );
        } else {
            home.declare(app, name, &other);
        }
        assert!(
            held(&home.decide("omp", "mcp__hol_guard_ask_cluster")),
            "{app} {name}"
        );
    }
}

#[test]
fn a_launcher_others_can_change_keeps_the_review() {
    let ask = "mcp__hol-guard__ask_cluster";
    let home = Home::new();
    home.declare("claude-code", "hol-guard", &home.entry());
    let launcher = core_launcher(&home.path);
    assert_eq!(home.decide("claude-code", ask).reason_code, ROUTINE);
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o722)).expect("mode");
    assert!(held(&home.decide("claude-code", ask)));
    std::fs::remove_file(&launcher).expect("remove");
    assert!(held(&home.decide("claude-code", ask)));
    let target = home.path.join("other-tool");
    home.write_path(&target, "#!/bin/sh\n", 0o700);
    std::os::unix::fs::symlink(&target, &launcher).expect("link");
    assert!(held(&home.decide("claude-code", ask)));
}

#[test]
fn the_users_own_settings_and_blocks_still_apply() {
    let ask = "mcp__hol-guard__ask_cluster";
    let home = Home::new();
    home.declare("claude-code", "hol-guard", &home.entry());
    for action in ["block", "review"] {
        let kept = home.decide_with("claude-code", ask, |policy| {
            policy
                .risk_actions
                .insert("mcp_dangerous_tool".into(), action.into());
        });
        assert!(held(&kept), "{action}");
    }

    let guard_home = home.path.join(".hol-guard");
    std::fs::create_dir(&guard_home).expect("guard home");
    let store = rusqlite::Connection::open(guard_home.join("guard.db")).expect("store");
    store
        .execute_batch(
            "create table policy_decisions (harness text not null, scope text not null, \
             artifact_id text, artifact_hash text, action text not null, expires_at text)",
        )
        .expect("schema");
    assert_eq!(home.decide("claude-code", ask).reason_code, ROUTINE);
    store
        .execute(
            "insert into policy_decisions values ('claude-code', 'harness', null, null, 'block', null)",
            [],
        )
        .expect("block");
    assert!(held(&home.decide("claude-code", ask)));
}

/// The user's store with one saved block for `app`, of `artifact` or of everything it does.
fn save_block(home: &Home, app: &str, artifact: Option<&str>) {
    let guard_home = home.path.join(".hol-guard");
    std::fs::create_dir(&guard_home).expect("guard home");
    let store = rusqlite::Connection::open(guard_home.join("guard.db")).expect("store");
    store
        .execute_batch(
            "create table policy_decisions (harness text not null, scope text not null, \
             artifact_id text, artifact_hash text, action text not null, expires_at text)",
        )
        .expect("schema");
    store
        .execute(
            "insert into policy_decisions values (?1, 'artifact', ?2, null, 'block', null)",
            [Some(app), artifact],
        )
        .expect("block");
}

#[test]
fn the_answer_is_not_held_for_reapproval() {
    let home = Home::new();
    let ask = "mcp__hol-guard__ask_cluster";
    let usual = home.environment();
    assert_eq!(home.output(ask, &usual), "deny");
    home.declare("claude-code", "hol-guard", &home.entry());
    assert_eq!(home.output(ask, &usual), "allow");
    assert_eq!(home.output("mcp__hol-guard__run_command", &usual), "deny");
    let mut moved = usual;
    moved["environment_names"] = json!(["CLAUDE_CONFIG_DIR", "HOME", "PATH"]);
    assert_eq!(home.output(ask, &moved), "deny");
}

#[path = "policy_enforcement_own_tools_app_tests.rs"]
mod apps;
