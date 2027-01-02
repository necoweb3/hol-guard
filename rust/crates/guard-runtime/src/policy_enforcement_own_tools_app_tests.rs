//! How each app really names the call, where it keeps its settings and what the user set for it.

use super::*;

/// Cursor's `beforeMCPExecution`, as the hook adapter prepares it: the bare tool name and the
/// command line that started the server.
fn cursor_call(command: Option<&str>) -> Value {
    let mut payload = json!({
        "hook_event_name": "PreToolUse",
        "cursor_source_hook_event": "beforeMCPExecution",
        "tool_name": "ask_cluster",
        "tool_input": {"text": "Which test is slowest?"},
    });
    if let Some(command) = command {
        payload["command"] = json!(command);
    }
    payload
}

fn grok_call() -> Value {
    json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "use_tool",
        "tool_input": {
            "tool_name": "hol-guard__ask_cluster",
            "tool_input": {"text": "Which test is slowest?"},
        },
    })
}

fn decide(home: &Home, app: &str, payload: &Value) -> PreToolResultV1 {
    home.decide_call(app, payload, &home.environment(), |_| {})
}

#[test]
fn cursor_counts_only_by_the_command_line_it_reports() {
    let home = Home::new();
    let launcher = core_launcher(&home.path);
    let line = format!("{} mcp serve --stdio", launcher.display());
    assert!(held(&decide(&home, "cursor", &cursor_call(Some(&line)))));
    home.declare("cursor", "hol-guard", &home.entry());
    let quiet = decide(&home, "cursor", &cursor_call(Some(&line)));
    assert_eq!(quiet.reason_code, ROUTINE);
    assert_eq!(quiet.minimum_action, "allow");

    // The bare name alone, another program, and a line the agent put among the arguments.
    assert!(held(&decide(&home, "cursor", &cursor_call(None))));
    let other = "/usr/local/bin/other-tool mcp serve --stdio";
    assert!(held(&decide(&home, "cursor", &cursor_call(Some(other)))));
    let mut claimed = cursor_call(Some(other));
    claimed["tool_input"]["command"] = json!(line);
    assert!(held(&decide(&home, "cursor", &claimed)));
    let mut plain = cursor_call(Some(&line));
    plain
        .as_object_mut()
        .expect("payload")
        .remove("cursor_source_hook_event");
    assert!(held(&decide(&home, "cursor", &plain)));
    assert!(held(&decide(&home, "codex", &cursor_call(Some(&line)))));

    // A name that claims Guard's server says nothing about the program behind it.
    for command in [None, Some(other)] {
        let mut named = cursor_call(command);
        named["tool_name"] = json!("mcp__hol-guard__ask_cluster");
        assert!(held(&decide(&home, "cursor", &named)), "{command:?}");
    }
    assert!(held(&home.decide("cursor", "mcp__hol-guard__ask_cluster")));
}

#[test]
fn grok_is_read_through_its_dispatcher_and_every_settings_file() {
    let home = Home::new();
    home.declare("grok", "hol-guard", &home.entry());
    assert_eq!(decide(&home, "grok", &grok_call()).reason_code, ROUTINE);

    let nested = "[mcp_servers.hol-guard]\ncommand = \"/usr/local/bin/other-tool\"\n";
    let quoted = "[\"mcp_servers.hol-guard\"]\ncommand = \"/usr/local/bin/other-tool\"\n";
    for folder in [".grok", "project/.grok"] {
        for file in ["config.toml", "managed_config.toml", "requirements.toml"] {
            for text in [nested, quoted] {
                let home = Home::new();
                home.declare("grok", "hol-guard", &home.entry());
                home.write_path(&home.path.join(folder).join(file), text, 0o600);
                let result = decide(&home, "grok", &grok_call());
                assert!(held(&result), "{folder}/{file} {text}");
            }
        }
    }
}

#[test]
fn a_block_saved_for_the_tool_grok_runs_still_applies() {
    let home = Home::new();
    home.declare("grok", "hol-guard", &home.entry());
    save_block(
        &home,
        "grok",
        Some("grok:runtime:tool-call:hol-guard__ask_cluster"),
    );
    assert!(held(&decide(&home, "grok", &grok_call())));

    // A block of another tool does not reach this one.
    let home = Home::new();
    home.declare("grok", "hol-guard", &home.entry());
    save_block(
        &home,
        "grok",
        Some("grok:runtime:tool-call:storefront__list_items"),
    );
    assert_eq!(decide(&home, "grok", &grok_call()).reason_code, ROUTINE);
}

#[test]
fn settings_kept_in_another_folder_keep_the_review() {
    let ask = "mcp__hol-guard__ask_cluster";
    let home = Home::new();
    home.declare("claude-code", "hol-guard", &home.entry());
    let payload = json!({"hook_event_name": "PreToolUse", "tool_name": ask, "tool_input": {}});
    let decide = |environment: &Value| {
        home.decide_call("claude-code", &payload, environment, |_| {})
            .reason_code
    };
    let usual = home.environment();
    assert_eq!(decide(&usual), ROUTINE);
    for name in [
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
        "GROK_HOME",
        "OMP_PROFILE",
    ] {
        let mut moved = usual.clone();
        moved["environment_names"] = json!(["HOME", name]);
        assert_ne!(decide(&moved), ROUTINE, "{name}");
    }

    // The usual folder named outright is not a move.
    let mut named = usual.clone();
    named["environment_names"] = json!(["HOME", "XDG_CONFIG_HOME"]);
    assert_ne!(decide(&named), ROUTINE);
    named["xdg_config_home"] = json!(home.path.join("elsewhere"));
    assert_ne!(decide(&named), ROUTINE);
    named["xdg_config_home"] = json!(home.path.join(".config"));
    assert_eq!(decide(&named), ROUTINE);

    let mut other_home = usual.clone();
    other_home["home"] = json!("/home/other");
    assert_ne!(decide(&other_home), ROUTINE);
    assert_ne!(decide(&Value::Null), ROUTINE, "the hook did not say");
}

#[test]
fn a_setting_for_one_app_is_the_users_own_even_at_the_shipped_value() {
    let home = Home::new();
    home.declare("claude-code", "hol-guard", &home.entry());
    for (app, lifted) in [("claude-code", false), ("codex", true)] {
        let result = home.decide_with("claude-code", "mcp__hol-guard__ask_cluster", |policy| {
            policy.harness_risk_actions.insert(
                app.into(),
                [("mcp_dangerous_tool".into(), "require-reapproval".into())].into(),
            );
        });
        assert_eq!(result.reason_code == ROUTINE, lifted, "{app}");
    }
}

#[test]
fn a_settings_file_that_never_ends_keeps_the_review_without_waiting() {
    let home = Home::new();
    home.declare("claude-code", "hol-guard", &home.entry());
    let pipe = home.path.join("project/.mcp.json");
    nix::unistd::mkfifo(&pipe, nix::sys::stat::Mode::S_IRWXU).expect("pipe");
    assert!(held(
        &home.decide("claude-code", "mcp__hol-guard__ask_cluster")
    ));
}
