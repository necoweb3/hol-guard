use super::*;
use crate::hook_watch_posture::harness_in_watch;
use crate::hook_watch_posture::tests::{save_acked_snapshot, sign_postures};

fn watch_settings(posture: &str) -> Value {
    let mut settings = settings(None);
    settings["posture_authority"] = json!({
        "startup_build_budget_ms": 9_000,
        "postures": {
            "harness_postures": {"codex": posture},
            "harness_watch_ends_at_us": {},
            "watch_ends_at_us": null,
        }
    });
    settings
}

/// The daemon saves the pushed policy, but its answer never arrives, so the
/// postures are not committed. An app that stays in Watch stays there, and one
/// that was just protected does not.
#[test]
fn a_publish_that_loses_its_ack_keeps_an_unchanged_watch_only() {
    for (posture, watched) in [("watch", true), ("protected", false)] {
        let root = home(&format!("lost-ack-{posture}"));
        sign_postures(&root, "enforce", &[("codex", "watch")]);
        let config = root.join(crate::package_authority_config::HOME_CONFIG_FILENAME);
        std::fs::write(config, "protection_posture = \"watch\"\n").unwrap();
        assert!(harness_in_watch(&root, "codex"));
        let mut request = request(&root);
        request["renew_after_generation"] = 5.into();
        let (answer, pushes) = run_with(&watch_settings(posture), &request, |envelope| {
            save_acked_snapshot(&root, &envelope["request"]["snapshot"]);
            json!({"output": null, "failure": "native_client_timed_out"})
        });
        assert!(answer.get("published").is_none(), "{answer}");
        let generation = pushes[0]["request"]["snapshot"]["generation"].as_u64();
        assert!(generation > Some(5), "{generation:?}");
        assert_eq!(harness_in_watch(&root, "codex"), watched, "{posture}");
    }
}
