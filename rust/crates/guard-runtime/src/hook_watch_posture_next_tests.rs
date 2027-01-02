use super::*;
use crate::hook_watch_posture::tests::{save_acked_snapshot, sign_postures, snapshot_at};
use crate::hook_watch_posture::{commit_posture_command, harness_in_watch};
use crate::package_authority_config::HOME_CONFIG_FILENAME;
use crate::policy_store::tests::test_root;
use std::path::PathBuf;

const WATCHED: [(&str, &str); 1] = [("claude-code", "watch")];

fn postures(posture: &str, ends: Option<i64>) -> PublicationPostures {
    let ends = ends.map_or_else(|| json!({}), |at| json!({"claude-code": at}));
    serde_json::from_value(json!({
        "harness_postures": {"claude-code": posture},
        "harness_watch_ends_at_us": ends,
        "watch_ends_at_us": null,
    }))
    .unwrap()
}

/// A home at generation 5 with `committed` signed for it.
fn home_at_5(label: &str, mode: &str, committed: &[(&str, &str)]) -> PathBuf {
    let home = test_root(&format!("watch-next-{label}"));
    sign_postures(&home, mode, committed);
    set_posture(&home, "watch");
    home
}

/// Put every app in `posture` in the settings.
fn set_posture(home: &Path, posture: &str) {
    set_settings(home, &format!("protection_posture = \"{posture}\"\n"));
}

fn set_settings(home: &Path, text: &str) {
    std::fs::write(home.join(HOME_CONFIG_FILENAME), text).unwrap();
}

/// Announce `published` for a new policy, as a publish does before its push.
fn push(
    home: &Path,
    generation: u64,
    mode: &str,
    published: &PublicationPostures,
) -> PolicySnapshotV3 {
    let snapshot = snapshot_at(home, generation, mode);
    published.announce(home, (generation, &snapshot.policy_digest), mode);
    snapshot
}

/// Save `snapshot` as the daemon does, without the commit that follows.
fn save(home: &Path, snapshot: &PolicySnapshotV3) {
    save_acked_snapshot(home, &serde_json::to_value(snapshot).unwrap());
}

fn watched(home: &Path) -> bool {
    harness_in_watch(home, "claude-code")
}

fn write(home: &Path, name: &str, value: &impl serde::Serialize) {
    persist_private_bytes(
        &home.join(STATE_DIRECTORY).join(name),
        &serde_json::to_vec(value).unwrap(),
        NEXT_MAX_BYTES,
        "harness_postures",
        home,
    )
    .unwrap();
}

fn next_file(home: &Path) -> PathBuf {
    home.join(STATE_DIRECTORY).join(NEXT_FILE_NAME)
}

fn key(home: &Path) -> Vec<u8> {
    read_verifier_key(&home.join(STATE_DIRECTORY))
        .unwrap()
        .to_vec()
}

#[test]
fn an_unchanged_watch_holds_before_its_commit() {
    let home = home_at_5("unchanged", "enforce", &WATCHED);
    let pushed = push(&home, 6, "enforce", &postures("watch", None));
    assert!(watched(&home));
    save(&home, &pushed);
    assert!(watched(&home));
    assert!(!harness_in_watch(&home, "codex"));
}

/// The publish may have read the settings before protection was turned on.
#[test]
fn an_announcement_yields_to_the_current_settings() {
    let home = home_at_5("settings", "enforce", &WATCHED);
    save(&home, &push(&home, 6, "enforce", &postures("watch", None)));
    assert!(watched(&home));
    set_posture(&home, "protected");
    assert!(!watched(&home));
}

/// The publish may also have read a Watch deadline that was later moved up.
#[test]
fn an_announcement_yields_to_an_earlier_deadline() {
    let home = home_at_5("sooner", "enforce", &WATCHED);
    save(&home, &push(&home, 6, "enforce", &postures("watch", None)));
    let entered = "2020-01-01T00:00:00Z";
    for (hours, expected) in [(1, false), (0, true)] {
        set_settings(
            &home,
            &format!(
                "protection_posture = \"watch\"\nwatch_entered_at = \"{entered}\"\n\
                 watch_auto_revert_hours = {hours}\n"
            ),
        );
        assert_eq!(watched(&home), expected, "machine {hours}");
        set_settings(
            &home,
            &format!(
                "watch_auto_revert_hours = {hours}\n[harness_postures]\nclaude-code = \"watch\"\n\
                 [harness_watch_entered_at]\nclaude-code = \"{entered}\"\n"
            ),
        );
        assert_eq!(watched(&home), expected, "app {hours}");
    }
}

/// Settings that keep a posture beside `mode = "observe"` are in Watch.
#[test]
fn observe_mode_in_the_settings_is_watch() {
    let home = home_at_5("observe-mode", "enforce", &WATCHED);
    save(&home, &push(&home, 6, "enforce", &postures("watch", None)));
    let observe = "mode = \"observe\"\nprotection_posture = \"protected\"\n";
    set_settings(&home, observe);
    assert!(watched(&home));
    let own = format!("{observe}[harness_postures]\nclaude-code = \"protected\"\n");
    set_settings(&home, &own);
    assert!(!watched(&home));
}

/// Two publishes lose their commit, and the second never reaches the daemon.
#[test]
fn a_push_that_fails_leaves_the_proof_of_the_saved_policy() {
    let home = home_at_5("failed-push", "enforce", &WATCHED);
    let watch = postures("watch", None);
    save(&home, &push(&home, 6, "enforce", &watch));
    for generation in [7, 8] {
        push(&home, generation, "enforce", &watch);
        assert!(watched(&home), "{generation}");
    }
    save(&home, &push(&home, 9, "enforce", &watch));
    assert!(watched(&home));
}

#[test]
fn the_same_policy_pushed_again_keeps_its_proof() {
    let home = home_at_5("again", "enforce", &WATCHED);
    let watch = postures("watch", None);
    let saved = push(&home, 6, "enforce", &watch);
    save(&home, &saved);
    watch.announce(&home, (6, &saved.policy_digest), "enforce");
    assert!(watched(&home));
}

#[test]
fn a_change_of_protection_is_never_carried() {
    for (label, committed, published) in [
        ("on", "watch", postures("protected", None)),
        ("off", "protected", postures("watch", None)),
        ("deadline", "watch", postures("watch", Some(i64::MAX))),
    ] {
        let home = home_at_5(label, "enforce", &[("claude-code", committed)]);
        save(&home, &push(&home, 6, "enforce", &published));
        assert!(!watched(&home), "{label}");
        assert!(!next_file(&home).exists(), "{label}");
    }
}

/// The machine-wide switch changes the mode and none of the signed postures.
#[test]
fn a_machine_wide_switch_waits_for_its_commit() {
    let none: PublicationPostures = serde_json::from_value(json!({
        "harness_postures": {}, "harness_watch_ends_at_us": {}, "watch_ends_at_us": null,
    }))
    .unwrap();
    let home = home_at_5("machine-wide", "enforce", &[]);
    save(&home, &push(&home, 6, "observe", &none));
    assert!(!watched(&home));
    // Nor does the next publish take the unconfirmed switch for granted.
    save(&home, &push(&home, 7, "observe", &none));
    assert!(!watched(&home));

    let home = home_at_5("machine-wide-on", "observe", &[]);
    save(&home, &push(&home, 6, "observe", &none));
    assert!(watched(&home));
    push(&home, 7, "enforce", &none);
    assert!(!next_file(&home).exists());
    assert!(!watched(&home));
}

/// Protection is turned on after a publish of the old postures lost its
/// commit: the new policy must not land on the generation they were signed for.
#[test]
fn turning_protection_on_moves_past_the_announced_generation() {
    let home = home_at_5("retire", "enforce", &WATCHED);
    let (watch, protected) = (postures("watch", None), postures("protected", None));
    assert_eq!(protected.generation_to_retire(&home), Some(5));
    save(&home, &push(&home, 6, "enforce", &watch));
    assert_eq!(protected.generation_to_retire(&home), Some(6));
    push(&home, 7, "enforce", &watch);
    assert_eq!(protected.generation_to_retire(&home), Some(7));
    assert_eq!(watch.generation_to_retire(&home), None);
    push(&home, 8, "enforce", &protected);
    assert!(!next_file(&home).exists());
    assert!(!watched(&home));
}

#[test]
fn an_announcement_for_another_policy_or_by_another_hand_proves_nothing() {
    let watch = postures("watch", None);
    let other = "0".repeat(64);
    for (label, generation, digest) in [("digest", 6, Some(other.as_str())), ("later", 7, None)] {
        let home = home_at_5(label, "enforce", &WATCHED);
        let saved = snapshot_at(&home, 6, "enforce");
        let digest = digest.unwrap_or(&saved.policy_digest);
        watch.announce(&home, (generation, digest), "enforce");
        assert!(next_file(&home).exists());
        save(&home, &saved);
        assert!(!watched(&home), "{label}");
    }

    let home = home_at_5("forged", "enforce", &WATCHED);
    let saved = push(&home, 6, "enforce", &watch);
    save(&home, &saved);
    assert!(watched(&home));
    let forged = watch.signed(6, &saved.policy_digest, &[9; 32]).unwrap();
    write(&home, NEXT_FILE_NAME, &[forged]);
    assert!(!watched(&home));

    // Genuine, but beside a committed sidecar that is forged, or missing.
    let genuine = watch.signed(6, &saved.policy_digest, &key(&home)).unwrap();
    write(&home, NEXT_FILE_NAME, &[genuine]);
    assert!(watched(&home));
    let forged = watch.signed(5, &saved.policy_digest, &[9; 32]).unwrap();
    write(&home, super::super::SIDECAR_FILE_NAME, &forged);
    assert!(!watched(&home));
    std::fs::remove_file(
        home.join(STATE_DIRECTORY)
            .join(super::super::SIDECAR_FILE_NAME),
    )
    .unwrap();
    assert!(!watched(&home));
}

#[test]
fn an_announced_watch_still_ends_at_its_deadline() {
    let home = home_at_5("expired", "enforce", &WATCHED);
    let expired = postures("watch", Some(1));
    let current = snapshot_at(&home, 5, "enforce");
    save(&home, &current);
    let committed = expired.signed(5, &current.policy_digest, &key(&home));
    write(&home, super::super::SIDECAR_FILE_NAME, &committed.unwrap());
    save(&home, &push(&home, 6, "enforce", &expired));
    assert!(next_file(&home).exists());
    assert!(!watched(&home));
}

/// Another process announces the next policy while this commit is written.
#[test]
fn a_commit_leaves_a_later_announcement() {
    let home = home_at_5("later-stays", "enforce", &WATCHED);
    let watch = postures("watch", None);
    let saved = push(&home, 6, "enforce", &watch);
    save(&home, &saved);
    let later = push(&home, 7, "enforce", &watch);
    let request = json!({
        "guard_home": home,
        "generation": 6,
        "policy_digest": saved.policy_digest,
        "postures": watch,
    });
    commit_posture_command(&serde_json::to_vec(&request).unwrap()).unwrap();
    save(&home, &later);
    assert!(watched(&home));
}

#[test]
fn the_commit_replaces_the_announcement() {
    let home = home_at_5("commit", "enforce", &WATCHED);
    let saved = push(&home, 6, "enforce", &postures("watch", None));
    save(&home, &saved);
    // The committed postures win over the announced ones from here on.
    let request = json!({
        "guard_home": home,
        "generation": 6,
        "policy_digest": saved.policy_digest,
        "postures": postures("protected", None),
    });
    commit_posture_command(&serde_json::to_vec(&request).unwrap()).unwrap();
    assert!(!next_file(&home).exists());
    assert!(!watched(&home));
}
