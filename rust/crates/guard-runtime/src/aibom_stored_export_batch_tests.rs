use super::*;
use serde_json::json;

fn input(home: &Path) -> Value {
    json!({
        "schema": BATCH_SCHEMA, "cwd": home, "report_home": home, "user_home": home, "python_minor": 14,
        "rows": [
            {"harness":"sample","artifact_id":"snapshot","artifact_type":"skill_file",
             "config_path":"absent.md","present":true,"last_policy_action":"allow"},
            {"harness":"sample","artifact_id":"pending","artifact_name":"A sample skill",
             "artifact_type":"skill_file","config_path":home.join("notes.md"),"present":true},
            {"harness":"sample","artifact_id":"missing","artifact_type":"skill_file",
             "config_path":"~/missing.md","present":true},
        ],
        "snapshot_items": [
            {"harness":"sample","artifact_id":"snapshot","metadata":"{\"versionInfo\":{\"label\":\"old snapshot\"}}"},
            {"harness":"sample","artifact_id":"snapshot","metadata":"{\"versionInfo\":{\"label\":\"new snapshot\"}}"},
            {"harness":"sample","artifact_id":"snapshot","metadata":"{}"},
        ]
    })
}

fn prepare(value: &Value) -> Batch {
    Batch::prepare(&serde_json::to_vec(value).unwrap()).unwrap()
}

#[test]
fn authorized_rows_wait_for_local_trust_and_keep_order_and_redaction() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(home.path().join("notes.md"), "ordinary sample notes").unwrap();
    let value = input(home.path());
    let batch = prepare(&value);
    let requests: Vec<_> = batch.requests().collect();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].0, 1);
    assert_eq!(requests[0].1["name"], "A sample skill");
    assert_eq!(
        requests[0].1["config_path"],
        json!(home.path().join("notes.md"))
    );
    let rows = batch
        .finish([(
            1,
            r#"{"config_path":"not-allowed","sourceOfTruth":{"label":"sample source"}}"#.to_owned(),
        )])
        .unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| row["artifact_id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["snapshot", "pending", "missing"]
    );
    assert_eq!(rows[0]["present"], true);
    assert_eq!(rows[0]["versionInfo"]["label"], "new snapshot");
    assert_eq!(rows[0]["trust_verdict"], "allow");
    assert_eq!(rows[1]["config_path"], "{home}/notes.md");
    assert_eq!(rows[1]["sourceLinks"][0]["label"], "sample source");
    assert_eq!(rows[1]["trust_verdict"], "unknown");
    assert_eq!(rows[2]["present"], false);
}

#[test]
fn a_failed_or_unexpected_evidence_response_cannot_return_partial_rows() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(home.path().join("notes.md"), "ordinary sample notes").unwrap();
    let value = input(home.path());
    for response in [
        Vec::new(),
        vec![(0, "{}".to_owned())],
        vec![(1, "{}".to_owned()), (1, "{}".to_owned())],
        vec![(1, "{}".to_owned()), (2, "{}".to_owned())],
        vec![(1, " ".repeat(MAX_BATCH_BYTES + 1))],
    ] {
        assert_eq!(
            prepare(&value).finish(response),
            Err(StoredExportError::SkillMetadataUnavailable)
        );
    }
    assert_eq!(
        prepare(&value).finish([(1, "not an extension record".to_owned())]),
        Err(StoredExportError::MetadataUnavailable),
    );
}

#[test]
fn refuses_extraneous_fields_and_unbound_caller_context() {
    let home = tempfile::tempdir().unwrap();
    let mut request = input(home.path());
    request["cwd"] = json!("relative-caller");
    assert!(matches!(
        Batch::prepare(&serde_json::to_vec(&request).unwrap()),
        Err(StoredExportError::InventoryPageInvalid)
    ));
    let mut request = input(home.path());
    request["unrequested"] = json!(true);
    assert!(matches!(
        Batch::prepare(&serde_json::to_vec(&request).unwrap()),
        Err(StoredExportError::InventoryPageInvalid)
    ));
}

fn fixture(home: &Path, rows: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema": BATCH_SCHEMA,
        "cwd": home, "report_home": home, "user_home": home,
        "python_minor": 14, "snapshot_items": [], "rows": rows,
    }))
    .unwrap()
}

#[test]
fn complete_rows_preserve_order_and_are_bound_to_exact_request() {
    let home = tempfile::tempdir().unwrap();
    let raw = fixture(
        home.path(),
        json!([
            {"artifact_id":"first","harness":"sample","artifact_type":"plugin","payload":"plain"},
            {"artifact_id":"second","harness":"sample","artifact_type":"plugin","payload":"β"}
        ]),
    );
    let altered = fixture(
        home.path(),
        json!([
            {"artifact_id":"second","harness":"sample","artifact_type":"plugin","payload":"β"},
            {"artifact_id":"first","harness":"sample","artifact_type":"plugin","payload":"plain"}
        ]),
    );
    let batch = Batch::prepare(&raw).unwrap();
    assert_eq!(batch.requests().count(), 0);
    assert_ne!(
        batch.binding(&raw).unwrap(),
        Batch::prepare(&altered).unwrap().binding(&altered).unwrap()
    );
    let rows = batch.finish([]).unwrap();
    assert_eq!(rows[0]["artifact_id"], "first");
    assert_eq!(rows[1]["artifact_id"], "second");
    assert_eq!(rows[1]["payload"], "β");
}

#[test]
fn row_count_limit_is_explicit() {
    let home = tempfile::tempdir().unwrap();
    let row = json!({"artifact_id":"fixture","harness":"sample","artifact_type":"plugin"});
    let good = fixture(home.path(), json!(vec![row.clone(); MAX_ROWS]));
    let bad = fixture(home.path(), json!(vec![row; MAX_ROWS + 1]));
    assert_eq!(
        Batch::prepare(&good).unwrap().finish([]).unwrap().len(),
        MAX_ROWS
    );
    assert!(Batch::prepare(&bad).is_err());
}

#[test]
fn missing_duplicate_and_foreign_local_evidence_refuse_the_whole_batch() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("notes.md");
    std::fs::write(&path, "Synthetic").unwrap();
    let raw = fixture(
        home.path(),
        json!([
            {"artifact_id":"plugin","harness":"sample","artifact_type":"plugin"},
            {"artifact_id":"skill","harness":"sample","artifact_name":"Notes","artifact_type":"skill_file","config_path":path,"present":true}
        ]),
    );
    let batch = Batch::prepare(&raw).unwrap();
    assert_eq!(batch.requests().map(|(i, _)| i).collect::<Vec<_>>(), [1]);
    assert!(batch.finish([]).is_err());
    let evidence = r#"{"versionInfo":{"label":"local","api_key":"synthetic-private"}}"#.to_string();
    assert!(Batch::prepare(&raw)
        .unwrap()
        .finish([(1, evidence.clone()), (1, evidence.clone())])
        .is_err());
    assert!(Batch::prepare(&raw)
        .unwrap()
        .finish([(0, evidence.clone()), (1, evidence.clone())])
        .is_err());
    let rows = Batch::prepare(&raw)
        .unwrap()
        .finish([(1, evidence)])
        .unwrap();
    assert_eq!(rows[1]["versionInfo"]["label"], "local");
    assert_eq!(rows[1]["versionInfo"]["api_key"], "[REDACTED]");
    assert_eq!(rows[1]["config_path"], "{home}/notes.md");
}
