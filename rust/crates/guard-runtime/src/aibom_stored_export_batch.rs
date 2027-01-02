//! Prepare bounded stored-export rows and finish them only when the existing
//! local trust provider has answered every requested row. Collection of
//! snapshots and the caller's authorized inventory read stay separate.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use guard_command::aibom_reporting::{
    prepare_stored_row, stored_export_identity, ArtifactMetadataIndex, HarnessContext,
    ReportingApi, ReportingDeps, StoreApi, StoredExportError, StoredExportRowPlan,
    StoredSkillObservation,
};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::aibom_stored_skill_path::{observes_with_username, ExistsErrors};
#[path = "aibom_stored_scalar_codec.rs"]
pub(crate) mod scalar_codec;
use scalar_codec::ScalarCodec;
#[path = "aibom_stored_path_resolve.rs"]
mod path_resolve;

const BATCH_SCHEMA: &str = "guard.aibom-stored-export-batch.v1";
pub(super) const MAX_BATCH_BYTES: usize = 16 * 1024 * 1024;
const MAX_ROWS: usize = 256;
const MAX_SNAPSHOT_ITEMS: usize = 2048;

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchInput {
    schema: String,
    /// Host values supplied by the reporting CLI, never the resident's own
    /// process CWD, default home, or Python version.
    cwd: PathBuf,
    report_home: PathBuf,
    user_home: Option<PathBuf>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    drive_cwds: BTreeMap<String, PathBuf>,
    #[serde(default)]
    scalar_map: BTreeMap<u32, u32>,
    #[serde(default)]
    reserved_scalars: std::collections::BTreeSet<u32>,
    #[serde(default = "default_true")]
    include_trust_verdict: bool,
    #[serde(default)]
    escaped_metadata: bool,
    python_minor: u16,
    rows: Vec<Map<String, Value>>,
    snapshot_items: Vec<SnapshotItem>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotItem {
    harness: String,
    artifact_id: String,
    /// JSON text preserves producer key order for the existing export redactor.
    metadata: String,
}

struct ExportServices<'a> {
    cwd: &'a Path,
    user_home: Option<&'a Path>,
    username: Option<&'a str>,
    drive_cwds: &'a BTreeMap<String, PathBuf>,
    codec: &'a ScalarCodec,
    exists_errors: ExistsErrors,
}

impl ReportingApi for ExportServices<'_> {
    fn observe_stored_skill_path(
        &self,
        raw: Option<&Value>,
        _context: &HarnessContext,
    ) -> Result<StoredSkillObservation, StoredExportError> {
        #[cfg(windows)]
        let drive_cwd = raw.and_then(Value::as_str).and_then(|value| {
            match Path::new(value).components().next() {
                Some(std::path::Component::Prefix(prefix)) => self
                    .drive_cwds
                    .get(&prefix.as_os_str().to_string_lossy().to_ascii_uppercase())
                    .map(PathBuf::as_path),
                _ => None,
            }
        });
        #[cfg(not(windows))]
        let drive_cwd = {
            let _ = self.drive_cwds;
            None
        };
        observes_with_username(
            raw,
            self.cwd,
            self.user_home,
            self.username,
            drive_cwd,
            self.exists_errors,
            Some(self.codec),
        )
    }

    fn extract_aibom_metadata_extensions(
        &self,
        _metadata: &Map<String, Value>,
    ) -> Result<Map<String, Value>, StoredExportError> {
        // This batch uses the real ordered redactor before creating a map.
        Err(StoredExportError::MetadataUnavailable)
    }

    fn apply_local_trust_metadata(
        &self,
        _artifact: &Map<String, Value>,
        _captured_at: &str,
        _item_kind: &str,
        _metadata: Map<String, Value>,
        _workspace_dir: Option<&Path>,
    ) -> Result<Map<String, Value>, StoredExportError> {
        Err(StoredExportError::SkillMetadataUnavailable)
    }

    fn _sync_summary(&self, _store: &dyn StoreApi) -> Map<String, Value> {
        Map::new()
    }
}

impl StoreApi for ExportServices<'_> {
    fn list_inventory(&self) -> Result<Vec<Map<String, Value>>, StoredExportError> {
        // This stage cannot broaden the caller's inventory read.
        Err(StoredExportError::InventoryUnavailable)
    }

    fn get_cloud_sync_profile(&self) -> Option<Value> {
        None
    }

    fn get_cloud_workspace_id(&self) -> Option<Value> {
        None
    }
}

struct ExportRedaction<'a> {
    cwd: &'a Path,
    drive_cwds: &'a BTreeMap<String, PathBuf>,
    codec: &'a ScalarCodec,
}
impl guard_command::aibom_reporting::RedactionApi for ExportRedaction<'_> {
    fn redact_local_path(&self, path: &Path, home: &Path) -> String {
        guard_command::inventory_path_redaction::redact_local_path_with(
            &path.to_string_lossy(),
            Some(home),
            self.cwd,
            &|text, cwd| path_resolve::resolve_encoded(self.codec, text, cwd, self.drive_cwds),
        )
    }
    fn _redact_command_value(&self, value: &str, home: &Path, workspace: Option<&Path>) -> String {
        guard_command::inventory_path_redaction::redact_command_value_with(
            value,
            home,
            workspace,
            self.cwd,
            &|text, cwd| path_resolve::resolve_encoded(self.codec, text, cwd, self.drive_cwds),
        )
    }
}
type EncodedFields = BTreeMap<String, String>;
fn extract_ordered(metadata: &str, escaped: bool) -> Result<EncodedFields, StoredExportError> {
    crate::inventory_export_redaction::aibom_extensions::extract_encoded_fields(metadata, escaped)
        .map(|v| v.into_iter().collect())
        .map_err(|_| StoredExportError::MetadataUnavailable)
}
fn field_placeholders(fields: &EncodedFields) -> Map<String, Value> {
    fields
        .keys()
        .map(|key| (key.clone(), Value::Null))
        .collect()
}
fn encode_row(
    row: Map<String, Value>,
    fields: &EncodedFields,
    codec: &ScalarCodec,
) -> Result<String, StoredExportError> {
    if fields.keys().any(|key| row.get(key) != Some(&Value::Null)) {
        return Err(StoredExportError::MetadataUnavailable);
    }
    let mut out = String::from("{");
    for (key, value) in row {
        if out.len() > 1 {
            out.push(',')
        }
        out.push_str(&codec.restore_json(
            &serde_json::to_string(&key).map_err(|_| StoredExportError::MetadataUnavailable)?,
        ));
        out.push(':');
        if let Some(encoded) = fields.get(&key) {
            out.push_str(encoded)
        } else {
            out.push_str(
                &codec.restore_json(
                    &serde_json::to_string(&value)
                        .map_err(|_| StoredExportError::MetadataUnavailable)?,
                ),
            );
        }
    }
    out.push('}');
    Ok(out)
}
pub(super) struct Batch {
    plans: Vec<StoredExportRowPlan>,
    fields: Vec<EncodedFields>,
    codec: ScalarCodec,
    escaped_metadata: bool,
}

impl Batch {
    pub(super) fn prepare(bytes: &[u8]) -> Result<Self, StoredExportError> {
        if bytes.len() > MAX_BATCH_BYTES {
            return Err(StoredExportError::InventoryPageInvalid);
        }
        let input: BatchInput =
            serde_json::from_slice(bytes).map_err(|_| StoredExportError::InventoryPageInvalid)?;
        if input.schema != BATCH_SCHEMA
            || input.rows.len() > MAX_ROWS
            || input.snapshot_items.len() > MAX_SNAPSHOT_ITEMS
            || input.python_minor < 10
            || !input.cwd.is_absolute()
            || !input.report_home.is_absolute()
            || input
                .user_home
                .as_ref()
                .is_some_and(|home| !home.is_absolute())
        {
            return Err(StoredExportError::InventoryPageInvalid);
        }
        let mut metadata = ArtifactMetadataIndex::new();
        let mut encoded = BTreeMap::new();
        for item in input.snapshot_items {
            let fields = extract_ordered(&item.metadata, input.escaped_metadata)?;
            if !fields.is_empty() {
                let key = (item.harness, item.artifact_id);
                metadata.insert(key.clone(), field_placeholders(&fields));
                encoded.insert(key, fields);
            }
        }
        let codec = ScalarCodec::reserved(input.scalar_map, input.reserved_scalars)?;
        let services = ExportServices {
            cwd: &input.cwd,
            user_home: input.user_home.as_deref(),
            username: input.username.as_deref(),
            drive_cwds: &input.drive_cwds,
            codec: &codec,
            exists_errors: if input.python_minor >= 14 {
                ExistsErrors::NotPresent
            } else {
                ExistsErrors::Selective
            },
        };
        let deps = ReportingDeps {
            api: &services,
            redaction: &ExportRedaction {
                cwd: &input.cwd,
                drive_cwds: &input.drive_cwds,
                codec: &codec,
            },
            store: &services,
        };
        let context = HarnessContext {
            home_dir: input.report_home,
            ..HarnessContext::default()
        };
        let plans = input
            .rows
            .iter()
            .map(|row| {
                prepare_stored_row(row, &metadata, &deps, &context, input.include_trust_verdict)
            })
            .collect::<Result<_, _>>()?;
        let fields = input
            .rows
            .iter()
            .map(|row| {
                encoded
                    .get(&stored_export_identity(row))
                    .cloned()
                    .unwrap_or_default()
            })
            .collect();
        Ok(Self {
            plans,
            fields,
            codec,
            escaped_metadata: input.escaped_metadata,
        })
    }

    pub(super) fn binding(&self, original: &[u8]) -> Result<String, StoredExportError> {
        use sha2::{Digest, Sha256};

        let mut digest = Sha256::new();
        digest.update(BATCH_SCHEMA.as_bytes());
        digest.update((original.len() as u64).to_be_bytes());
        digest.update(original);
        digest.update((self.plans.len() as u64).to_be_bytes());
        for plan in &self.plans {
            plan.bind(&mut digest)?;
        }
        for (marker, point) in self.codec.mapping() {
            digest.update(marker.to_be_bytes());
            digest.update(point.to_be_bytes());
        }
        Ok(hex::encode(digest.finalize()))
    }

    /// Only the pending provider requests are visible between stages; none of
    /// the report rows leave the batch until every response is present.
    pub(super) fn requests(&self) -> impl Iterator<Item = (usize, &Map<String, Value>)> {
        self.plans
            .iter()
            .enumerate()
            .filter_map(|(index, plan)| match plan {
                StoredExportRowPlan::NeedsLocalTrust(work) => Some((index, work.artifact())),
                StoredExportRowPlan::Complete(_) => None,
            })
    }

    pub(super) fn encoded_requests(&self) -> Result<Vec<Value>, StoredExportError> {
        self.requests()
            .map(|(index, artifact)| {
                let raw = serde_json::to_string(artifact)
                    .map_err(|_| StoredExportError::MetadataUnavailable)?;
                Ok(serde_json::json!({"index":index,"artifact_json":self.codec.restore_json(&raw)}))
            })
            .collect()
    }

    pub(super) fn finish(
        self,
        responses: impl IntoIterator<Item = (usize, String)>,
    ) -> Result<Vec<Map<String, Value>>, StoredExportError> {
        self.finish_encoded(responses)?
            .iter()
            .map(|row| {
                serde_json::from_str(row).map_err(|_| StoredExportError::MetadataUnavailable)
            })
            .collect()
    }

    pub(super) fn finish_encoded(
        self,
        responses: impl IntoIterator<Item = (usize, String)>,
    ) -> Result<Vec<String>, StoredExportError> {
        let mut evidence = BTreeMap::new();
        let mut bytes: usize = 0;
        for (index, metadata) in responses {
            bytes = bytes.saturating_add(metadata.len());
            if bytes > MAX_BATCH_BYTES
                || evidence.len() >= MAX_ROWS
                || evidence.insert(index, metadata).is_some()
            {
                return Err(StoredExportError::SkillMetadataUnavailable);
            }
        }
        let mut rows = Vec::with_capacity(self.plans.len());
        for (index, (plan, mut fields)) in self.plans.into_iter().zip(self.fields).enumerate() {
            let row = match plan {
                StoredExportRowPlan::Complete(row) => row,
                StoredExportRowPlan::NeedsLocalTrust(work) => {
                    let metadata = evidence
                        .remove(&index)
                        .ok_or(StoredExportError::SkillMetadataUnavailable)?;
                    fields = extract_ordered(&metadata, self.escaped_metadata)?;
                    work.finish(&AlreadyRedacted, &field_placeholders(&fields))?
                }
            };
            rows.push(encode_row(row, &fields, &self.codec)?);
        }
        if !evidence.is_empty() {
            return Err(StoredExportError::SkillMetadataUnavailable);
        }
        Ok(rows)
    }
}

/// This is only fed output of the ordered export redactor above. The other
/// ReportingApi methods deliberately cannot observe or enrich anything.
struct AlreadyRedacted;

impl ReportingApi for AlreadyRedacted {
    fn extract_aibom_metadata_extensions(
        &self,
        metadata: &Map<String, Value>,
    ) -> Result<Map<String, Value>, StoredExportError> {
        Ok(metadata.clone())
    }
    fn observe_stored_skill_path(
        &self,
        _: Option<&Value>,
        _: &HarnessContext,
    ) -> Result<StoredSkillObservation, StoredExportError> {
        Err(StoredExportError::SkillPathUnavailable)
    }
    fn apply_local_trust_metadata(
        &self,
        _: &Map<String, Value>,
        _: &str,
        _: &str,
        _: Map<String, Value>,
        _: Option<&Path>,
    ) -> Result<Map<String, Value>, StoredExportError> {
        Err(StoredExportError::SkillMetadataUnavailable)
    }
    fn _sync_summary(&self, _: &dyn StoreApi) -> Map<String, Value> {
        Map::new()
    }
}

#[cfg(test)]
#[path = "aibom_stored_export_batch_tests.rs"]
mod tests;
