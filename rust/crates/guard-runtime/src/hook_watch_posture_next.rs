//! The postures of a policy that is saved but not yet confirmed.
//!
//! The daemon saves a new policy snapshot first and signs the postures for it
//! once the publisher has the ACK. Between the two, and for as long as the ACK
//! is late or lost, `harness-postures-v1.json` still names the snapshot before
//! it and proves nothing, although the user changed no posture.
//!
//! So a publish that leaves the postures as they were signs them for the exact
//! snapshot it is about to push, in a file of its own. It does so only where
//! the saved policy proves those postures and has the same mode, and it keeps
//! that proof in the file, because the push may fail. The file counts only
//! beside a committed sidecar that is genuine, older, and says the same. A
//! publish that changes the mode, a posture or a Watch deadline removes it. A
//! changed posture or deadline also takes a generation past it, so turning
//! protection on never leans on it.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use guard_policy_snapshot::PolicySnapshotV3;
use serde_json::{json, Value};

use super::{
    authenticated_snapshot, persist_private_bytes, read_posture_bytes, read_private_file,
    read_sidecar, read_verifier_key, sidecar_authentic, sidecar_genuine, sidecar_mac,
    PublicationPostures, Sidecar, SIDECAR_MAX_BYTES, SIDECAR_SCHEMA, STATE_DIRECTORY,
};
use crate::guard_config_harness::{effective_map, global_effective};
use crate::guard_config_load::load_under;
use crate::guard_config_resolve::{watch_deadlines, WatchInput};
use crate::managed_policy_floor::effective_managed_policy;
use crate::managed_policy_load::{load_managed_policy, ManagedPolicySource};

pub(super) const NEXT_FILE_NAME: &str = "harness-postures-next-v1.json";
/// Two sidecars: the saved policy's and the pushed one's.
const NEXT_MAX_BYTES: u64 = 2 * SIDECAR_MAX_BYTES + 16;

impl PublicationPostures {
    /// Vacate the previous sidecar's generation before changing its postures.
    /// If publication stops between the two writes, it then cannot prove Watch.
    pub(crate) fn generation_to_retire(&self, guard_home: &Path) -> Option<u64> {
        let state_base = guard_home.join(STATE_DIRECTORY);
        let bytes = read_posture_bytes(guard_home, &state_base)?;
        let previous: Value = serde_json::from_slice(&bytes).ok()?;
        if previous["schema"] != SIDECAR_SCHEMA {
            return None;
        }
        let generation = previous["generation"].as_u64().filter(|value| *value > 0)?;
        let expected = serde_json::to_value(self).ok()?;
        let changed = expected
            .as_object()?
            .iter()
            .any(|(name, value)| &previous[name] != value);
        changed.then(|| {
            announced(guard_home, &state_base).map_or(generation, |next| next.max(generation))
        })
    }

    /// Sign these postures for the snapshot about to be pushed when the saved
    /// one proves the same under the same `mode`, and drop the file otherwise.
    /// A failed write only leaves Watch unproven until the commit.
    pub(crate) fn announce(
        &self,
        guard_home: &Path,
        (generation, policy_digest): (u64, &str),
        mode: &str,
    ) {
        let state_base = guard_home.join(STATE_DIRECTORY);
        let held_and_next = || {
            let key = zeroize::Zeroizing::new(read_verifier_key(&state_base).ok()?);
            let saved = authenticated_snapshot(&state_base, guard_home, &key[..])?;
            let (held, _) = postures_for(&saved, guard_home, &state_base, &key[..])?;
            let next = self.signed(generation, policy_digest, &key[..])?;
            // The saved snapshot pushed again keeps the proof it has.
            let again = held.mac == next.mac;
            (saved.mode == mode && (again || precedes(&held, &next))).then_some([held, next])
        };
        let Some(bytes) = held_and_next().and_then(|both| serde_json::to_vec(&both).ok()) else {
            return withdraw(&state_base);
        };
        let _ = persist_private_bytes(
            &state_base.join(NEXT_FILE_NAME),
            &bytes,
            NEXT_MAX_BYTES,
            "harness_postures",
            guard_home,
        );
    }

    pub(super) fn signed(
        &self,
        generation: u64,
        policy_digest: &str,
        key: &[u8],
    ) -> Option<Sidecar> {
        let mut sidecar = Sidecar {
            schema: SIDECAR_SCHEMA.to_owned(),
            generation,
            policy_digest: policy_digest.to_owned(),
            harness_postures: self.harness_postures.clone(),
            harness_watch_ends_at_us: self
                .harness_watch_ends_at_us
                .iter()
                .map(|(harness, at)| Some((harness.clone(), u64::try_from(*at).ok()?)))
                .collect::<Option<_>>()?,
            watch_ends_at_us: self.watch_ends_at_us.map(u64::try_from).transpose().ok()?,
            mac: String::new(),
        };
        sidecar.mac = sidecar_mac(&sidecar, key)?;
        Some(sidecar)
    }
}

/// The signed postures that hold for `snapshot`, and whether they are the
/// committed ones. While that commit is still to come, the same ones announced
/// for the snapshot hold.
pub(super) fn postures_for(
    snapshot: &PolicySnapshotV3,
    guard_home: &Path,
    state_base: &Path,
    key: &[u8],
) -> Option<(Sidecar, bool)> {
    let committed = read_sidecar(guard_home, state_base)?;
    if sidecar_authentic(&committed, snapshot, key) {
        return Some((committed, true));
    }
    let next = read_next(guard_home, state_base).into_iter().find(|next| {
        sidecar_authentic(next, snapshot, key)
            && sidecar_genuine(&committed, key)
            && precedes(&committed, next)
    })?;
    Some((next, false))
}

/// Whether the current settings put `harness` in Watch, and its Watch has not
/// run out by them. The signed posture alone is not enough while a daemon
/// runs: when the user turns protection back on, or ends Watch sooner, it still
/// says what held before until the new policy is published, and that publish is
/// one of the reasons a call goes unreviewed.
pub(crate) fn set_to_watch(guard_home: &Path, harness: &str) -> bool {
    live_watch(guard_home, harness).unwrap_or(false)
}

fn live_watch(guard_home: &Path, harness: &str) -> Option<bool> {
    let managed = load_managed_policy(&ManagedPolicySource::native());
    let managed = effective_managed_policy(&managed);
    let config = load_under(guard_home, None, managed.as_ref()).ok()?;
    let posture = config["protection_posture"].as_str()?;
    let watch: WatchInput = serde_json::from_value(json!({
        "auto_revert_hours": config["watch_auto_revert_hours"],
        "protection_posture": posture,
        "watch_entered_at": config["watch_entered_at"],
        "harness_postures": config["harness_postures"],
        "harness_watch_entered_at": config["harness_watch_entered_at"],
    }))
    .ok()?;
    let overrides: BTreeMap<String, String> =
        serde_json::from_value(config["harness_postures"].clone()).ok()?;
    let baseline = global_effective(posture, config["mode"].as_str()?);
    if effective_map(baseline, &overrides).get(harness)? != "watch" {
        return Some(false);
    }
    let (machine_ends, harness_ends) = watch_deadlines(&watch);
    let ends = if overrides.contains_key(harness) {
        harness_ends.get(harness).copied()
    } else {
        machine_ends
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    let now = i64::try_from(now.as_micros()).ok()?;
    Some(ends.is_none_or(|ends| now < ends))
}

/// Remove the announced postures that `committed` has replaced. Another
/// process may have announced a later policy meanwhile, and that one stays.
pub(super) fn withdraw_through(guard_home: &Path, state_base: &Path, committed: &Sidecar) {
    if announced(guard_home, state_base).is_none_or(|next| next <= committed.generation) {
        withdraw(state_base);
    }
}

fn withdraw(state_base: &Path) {
    let _ = std::fs::remove_file(state_base.join(NEXT_FILE_NAME));
}

/// Whether `next` carries on what `committed` says for an older snapshot.
fn precedes(committed: &Sidecar, next: &Sidecar) -> bool {
    committed.generation < next.generation
        && committed.harness_postures == next.harness_postures
        && committed.harness_watch_ends_at_us == next.harness_watch_ends_at_us
        && committed.watch_ends_at_us == next.watch_ends_at_us
}

fn read_next(guard_home: &Path, state_base: &Path) -> Vec<Sidecar> {
    let path = state_base.join(NEXT_FILE_NAME);
    read_private_file(&path, NEXT_MAX_BYTES, "harness_postures", guard_home)
        .ok()
        .flatten()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// The newest generation the announced postures are signed for.
fn announced(guard_home: &Path, state_base: &Path) -> Option<u64> {
    let key = zeroize::Zeroizing::new(read_verifier_key(state_base).ok()?);
    read_next(guard_home, state_base)
        .iter()
        .filter(|next| sidecar_genuine(next, &key[..]))
        .map(|next| next.generation)
        .max()
}

#[cfg(test)]
#[path = "hook_watch_posture_next_tests.rs"]
mod tests;
