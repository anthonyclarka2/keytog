//! SPEC §17.1 countermeasure ablations, §17.4 resilience drills, and Seam 2
//! chaos tests.
//!
//! Every deployment is seeded. The only OS entropy is inside the real
//! ciphertext and envelope producers and the focused jitter-policy test; no
//! assertion depends on specific random bytes. The baseline equality-class
//! check relies on distinct 24-byte nonces, whose collision probability is
//! negligible.

use crate::support;

use async_trait::async_trait;
use keytog_atproto::backup::{
    CastleRestoreVerify, KeepRestoreVerify, RestoreVerifyContext, backup_vault, restore_vault,
};
use keytog_atproto::chaos::{
    ChaosFault, ChaosPlan, ChaosStep, TestDeployment, run_chaos, simulate_deployment,
};
use keytog_atproto::{
    BlobRef, FileAnchorPublisher, HostileMutation, HostilePdsAdapter, MemoryAdapter, PdsConfig,
    PublicPdsAdapter, RecordPage, RecordPath, RecordRef, RecordWrite, RepoFormat, ResponseLimits,
    StorageAdapter, StorageError, StoreRevision, StoredRecord,
};
use keytog_core::adversary::{Countermeasures, analyze_view};
use keytog_core::backup::BackupLimits;
use keytog_core::car::{CarLimits, RepoVerifyingKey, verify_repo_car};
use keytog_core::castle::JitterPolicy;
use serde_json::json;
use sha2::{Digest, Sha256};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SEED: u64 = 0x006B_6579_746F_6701;

fn baseline() -> Countermeasures {
    Countermeasures::default()
}

#[tokio::test]
async fn baseline_deployment_meets_the_spec_targets() {
    let report = simulate_deployment(SEED, baseline())
        .await
        .expect("baseline deployment");

    assert_eq!(report.plaintext_bytes_recovered, 0);
    assert_eq!(report.exact_sizes_recovered, 0);
    assert_eq!(report.equality_classes_found, 0);
    assert_eq!(report.mime_label_leaks, 0);
    assert_eq!(report.non_power_of_two_object_counts, 0);
    assert_eq!(report.plaintext_private_timestamps, 0);
    assert!(report.timestamps_jittered);
    assert_eq!(report.signature_failures_detected, 0);
    assert_eq!(report.audit_failures_detected, 0);
    // Castle [1, 1, 4] and Keep [2, 4] plus one-chunk indexes give {1, 2, 4}.
    assert_eq!(report.distinct_count_buckets, 3);
}

#[tokio::test]
async fn encryption_ablation_exposes_plaintext_and_private_timestamps() {
    let report = simulate_deployment(
        SEED,
        Countermeasures {
            encryption: false,
            ..baseline()
        },
    )
    .await
    .expect("encryption ablation");

    assert!(report.plaintext_bytes_recovered > 0);
    // The two identical Castle objects publish identical plaintext chunks.
    assert_eq!(report.equality_classes_found, 1);
    assert!(report.plaintext_private_timestamps > 0);
    assert_eq!(report.exact_sizes_recovered, 0);
    assert_eq!(report.non_power_of_two_object_counts, 0);
    assert_eq!(report.mime_label_leaks, 0);
    assert!(report.timestamps_jittered);
    assert_eq!(report.signature_failures_detected, 0);
    assert_eq!(report.audit_failures_detected, 0);
}

#[tokio::test]
async fn bucket_padding_ablation_exposes_sizes_counts_and_buckets() {
    let baseline_report = simulate_deployment(SEED, baseline())
        .await
        .expect("baseline");
    let report = simulate_deployment(
        SEED,
        Countermeasures {
            bucket_padding: false,
            ..baseline()
        },
    )
    .await
    .expect("bucket-padding ablation");

    assert!(report.exact_sizes_recovered > 0);
    // Only the three-chunk Castle object is non-power-of-two.
    assert_eq!(report.non_power_of_two_object_counts, 1);
    assert_eq!(report.distinct_count_buckets, 4);
    assert!(report.distinct_count_buckets > baseline_report.distinct_count_buckets);
    assert_eq!(report.plaintext_bytes_recovered, 0);
    assert_eq!(report.equality_classes_found, 0);
    assert_eq!(report.mime_label_leaks, 0);
    assert!(report.timestamps_jittered);
    assert_eq!(report.signature_failures_detected, 0);
    assert_eq!(report.audit_failures_detected, 0);
}

#[tokio::test]
async fn jitter_ablation_is_observable_in_the_commit_transcript() {
    let report = simulate_deployment(
        SEED,
        Countermeasures {
            jitter: false,
            ..baseline()
        },
    )
    .await
    .expect("jitter ablation");

    assert!(!report.timestamps_jittered);
    assert_eq!(report.plaintext_bytes_recovered, 0);
    assert_eq!(report.exact_sizes_recovered, 0);
    assert_eq!(report.equality_classes_found, 0);
    assert_eq!(report.mime_label_leaks, 0);
    assert_eq!(report.non_power_of_two_object_counts, 0);
    assert_eq!(report.plaintext_private_timestamps, 0);
}

#[tokio::test]
async fn mime_gate_ablation_leaks_a_public_label() {
    let report = simulate_deployment(
        SEED,
        Countermeasures {
            mime_gate: false,
            ..baseline()
        },
    )
    .await
    .expect("MIME-gate ablation");

    assert!(report.mime_label_leaks > 0);
    assert_eq!(report.plaintext_bytes_recovered, 0);
    assert_eq!(report.exact_sizes_recovered, 0);
    assert_eq!(report.equality_classes_found, 0);
    assert_eq!(report.non_power_of_two_object_counts, 0);
    assert_eq!(report.plaintext_private_timestamps, 0);
    assert!(report.timestamps_jittered);
    // The signed records keep the generic blob label; only upload metadata
    // leaks, so the real verifier and auditor still pass.
    assert_eq!(report.signature_failures_detected, 0);
    assert_eq!(report.audit_failures_detected, 0);
}

#[tokio::test]
async fn audit_and_signature_ablation_is_detected_by_real_checks() {
    let report = simulate_deployment(
        SEED,
        Countermeasures {
            audit_and_signatures: false,
            ..baseline()
        },
    )
    .await
    .expect("audit ablation");

    // One stripped citem and one stripped kitem; one missing Castle
    // cenvelope and one missing Keep device envelope are detected by the real
    // verifier and repository audit.
    assert_eq!(report.signature_failures_detected, 2);
    assert_eq!(report.audit_failures_detected, 2);
    assert_eq!(report.plaintext_bytes_recovered, 0);
    assert_eq!(report.exact_sizes_recovered, 0);
    assert_eq!(report.equality_classes_found, 0);
    assert_eq!(report.mime_label_leaks, 0);
    assert_eq!(report.non_power_of_two_object_counts, 0);
    assert_eq!(report.plaintext_private_timestamps, 0);
    assert!(report.timestamps_jittered);
}

#[tokio::test]
async fn every_countermeasure_disabled_flips_every_axis() {
    let report = simulate_deployment(
        SEED,
        Countermeasures {
            encryption: false,
            bucket_padding: false,
            jitter: false,
            mime_gate: false,
            audit_and_signatures: false,
        },
    )
    .await
    .expect("full ablation");

    assert!(report.plaintext_bytes_recovered > 0);
    assert!(report.exact_sizes_recovered > 0);
    assert!(report.equality_classes_found > 0);
    assert!(report.mime_label_leaks > 0);
    assert!(report.non_power_of_two_object_counts > 0);
    assert!(report.plaintext_private_timestamps > 0);
    assert!(!report.timestamps_jittered);
    assert!(report.signature_failures_detected > 0);
    assert!(report.audit_failures_detected > 0);
}

#[tokio::test]
async fn chaos_plan_detects_every_planned_step() {
    let deployment = TestDeployment::build(SEED + 1, baseline())
        .await
        .expect("deployment");
    let citem = deployment.castle_item_rkeys()[0].clone();
    let cenvelope = deployment.castle_envelope_rkey().to_string();
    let kitem = deployment.keep_item_rkeys()[0].clone();
    let cid = deployment
        .first_keep_blob_cid()
        .expect("first Keep blob")
        .to_string();

    let steps = vec![
        ChaosStep::Mutation(HostileMutation::StripSignatures {
            collection: "dev.keytog.citem".to_string(),
            rkey: citem,
        }),
        ChaosStep::Mutation(HostileMutation::CorruptBlob { cid }),
        ChaosStep::Mutation(HostileMutation::DeleteMiddleEntry { seq: 2 }),
        ChaosStep::Mutation(HostileMutation::TruncateHead { seq: 1 }),
        ChaosStep::Mutation(HostileMutation::DeleteCastleRecord {
            collection: "dev.keytog.cenvelope".to_string(),
            rkey: cenvelope,
        }),
        ChaosStep::Mutation(HostileMutation::SwapKeepIndex {
            value: json!({"$type": "dev.keytog.keepIndex", "indexSeq": 99}),
        }),
        ChaosStep::Mutation(HostileMutation::DeleteKeepRecord {
            collection: "dev.keytog.kitem".to_string(),
            rkey: kitem,
        }),
        ChaosStep::Mutation(HostileMutation::MimeOverride {
            mime_type: "image/png".to_string(),
        }),
        ChaosStep::Fault(ChaosFault::Unavailable {
            probe: RecordPath::new("dev.keytog.manifest", "self"),
        }),
    ];
    let mut plan = ChaosPlan::new(steps);
    for head in deployment.observed_heads() {
        plan = plan.with_observed_head(head.clone());
    }
    let report = run_chaos(deployment.adapter(), plan)
        .await
        .expect("chaos run");

    assert_eq!(report.steps().len(), 9);
    assert!(report.all_detected(), "{:?}", report.steps());
    assert!(report.all_honest_copies_readable(), "{:?}", report.steps());
    assert!(!report.all_backups_restored());
    assert!(report.steps().iter().all(|step| !step.backup_restored));
}

#[tokio::test]
async fn delete_a_record_then_restore_from_r2() {
    let deployment = TestDeployment::build(SEED + 2, baseline())
        .await
        .expect("deployment");
    let backup = MemoryAdapter::new(keytog_atproto::chaos::HARNESS_REPOSITORY)
        .expect("R-2 backup")
        .with_vault_id(deployment.keep_pin().vault_id_text())
        .expect("vault");
    let manifest = backup_vault(
        deployment.adapter(),
        &backup,
        &deployment.transfer_context(),
        &BackupLimits::default(),
    )
    .await
    .expect("backup to R-2");

    let keep_rkey = deployment.keep_item_rkeys()[0].clone();
    let mut chaos = run_chaos(
        deployment.adapter(),
        ChaosPlan::new(vec![ChaosStep::Fault(ChaosFault::Unavailable {
            probe: RecordPath::new("dev.keytog.kitem", keep_rkey.as_str()),
        })]),
    )
    .await
    .expect("chaos outage");
    assert!(chaos.steps()[0].detected);
    assert!(chaos.steps()[0].honest_copy_readable);
    assert!(!chaos.steps()[0].backup_restored);
    assert!(!chaos.all_backups_restored());

    let blob_cid = deployment
        .first_keep_blob_cid()
        .expect("first Keep blob")
        .to_string();
    deployment
        .adapter()
        .delete_record("dev.keytog.kitem", &keep_rkey)
        .await
        .expect("delete referencing record");
    assert!(
        deployment
            .adapter()
            .get_record("dev.keytog.kitem", &keep_rkey)
            .await
            .expect("read deleted")
            .is_none()
    );
    // The blob bytes are content-addressed and still exist, but the signed
    // reference that makes them part of the object is gone.
    assert_eq!(
        deployment
            .adapter()
            .get_blob(&blob_cid)
            .await
            .expect("orphan blob")
            .len(),
        keytog_core::container::CHUNK_TOTAL_LEN
    );

    let restored = MemoryAdapter::new(keytog_atproto::chaos::HARNESS_REPOSITORY)
        .expect("restore destination")
        .with_vault_id(deployment.keep_pin().vault_id_text())
        .expect("vault");
    let castle_rkey = deployment.castle_item_rkeys()[0].clone();
    let (castle_key, castle_digest) = deployment
        .castle_sample_from(deployment.adapter(), &castle_rkey)
        .await
        .expect("castle sample");
    let castle_samples = [(castle_key, castle_digest)];
    let evidence_index = deployment.keep_item_rkeys().len() - 1;
    let evidence_rkey = deployment.keep_item_rkeys()[evidence_index].clone();
    let evidence_digest: [u8; 32] = Sha256::digest(
        deployment
            .keep_content(evidence_index)
            .expect("keep content"),
    )
    .into();
    let keep_samples = [(evidence_rkey, evidence_digest)];
    let report = restore_vault(
        &backup,
        &restored,
        &manifest,
        &RestoreVerifyContext {
            transfer: deployment.transfer_context(),
            castle: Some(CastleRestoreVerify {
                trust_pin: deployment.castle_pin(),
                epoch_key: deployment.castle_epoch_key(),
                member_id: deployment.castle_member_id(),
                puk: deployment.castle_puk(),
                samples: &castle_samples,
                evidence: None,
            }),
            keep: Some(KeepRestoreVerify {
                trust_pin: deployment.keep_pin(),
                epoch_key: deployment.keep_epoch_key(),
                samples: &keep_samples,
                evidence: None,
            }),
        },
        &BackupLimits::default(),
    )
    .await
    .expect("restore from R-2");

    assert_eq!(report.records_restored, manifest.records.len());
    assert!(
        restored
            .get_record("dev.keytog.kitem", &keep_rkey)
            .await
            .expect("restored read")
            .is_some()
    );
    assert!(chaos.mark_backup_restored(0));
    assert!(chaos.all_backups_restored());
    let object = deployment
        .load_keep_object_from(&restored, &keep_rkey)
        .await
        .expect("decrypt restored object");
    assert_eq!(
        object.content(),
        deployment.keep_content(0).expect("keep content")
    );
}

#[tokio::test]
async fn account_loss_restores_from_r2_and_a_keep_sample_decrypts() {
    let deployment = TestDeployment::build(SEED + 3, baseline())
        .await
        .expect("deployment");
    let backup = MemoryAdapter::new(keytog_atproto::chaos::HARNESS_REPOSITORY)
        .expect("R-2 backup")
        .with_vault_id(deployment.keep_pin().vault_id_text())
        .expect("vault");
    let manifest = backup_vault(
        deployment.adapter(),
        &backup,
        &deployment.transfer_context(),
        &BackupLimits::default(),
    )
    .await
    .expect("backup to R-2");

    // The original account is gone. Restore into a fresh empty repository.
    let restored = MemoryAdapter::new(keytog_atproto::chaos::HARNESS_REPOSITORY)
        .expect("restored account")
        .with_vault_id(deployment.keep_pin().vault_id_text())
        .expect("vault");
    let keep_rkey = deployment.keep_item_rkeys()[0].clone();
    let content = deployment.keep_content(0).expect("keep content").to_vec();
    let digest: [u8; 32] = Sha256::digest(&content).into();
    let samples = vec![(keep_rkey.clone(), digest)];
    let castle_rkey = deployment.castle_item_rkeys()[0].clone();
    let (castle_key, castle_digest) = deployment
        .castle_sample_from(deployment.adapter(), &castle_rkey)
        .await
        .expect("castle sample");
    let castle_samples = [(castle_key, castle_digest)];
    let report = restore_vault(
        &backup,
        &restored,
        &manifest,
        &RestoreVerifyContext {
            transfer: deployment.transfer_context(),
            castle: Some(CastleRestoreVerify {
                trust_pin: deployment.castle_pin(),
                epoch_key: deployment.castle_epoch_key(),
                member_id: deployment.castle_member_id(),
                puk: deployment.castle_puk(),
                samples: &castle_samples,
                evidence: None,
            }),
            keep: Some(KeepRestoreVerify {
                trust_pin: deployment.keep_pin(),
                epoch_key: deployment.keep_epoch_key(),
                samples: &samples,
                evidence: None,
            }),
        },
        &BackupLimits::default(),
    )
    .await
    .expect("restore from R-2");

    assert_eq!(report.records_restored, manifest.records.len());
    assert_eq!(report.verified_samples.len(), 2);
    let object = deployment
        .load_keep_object_from(&restored, &keep_rkey)
        .await
        .expect("decrypt restored sample");
    assert_eq!(object.content(), content.as_slice());
}

#[tokio::test]
async fn corrupt_r2_blob_is_detected_and_r3_recovers_the_object() {
    let deployment = TestDeployment::build(SEED + 4, baseline())
        .await
        .expect("deployment");
    let r2 = MemoryAdapter::new(keytog_atproto::chaos::HARNESS_REPOSITORY)
        .expect("R-2")
        .with_vault_id(deployment.keep_pin().vault_id_text())
        .expect("vault");
    let _manifest = backup_vault(
        deployment.adapter(),
        &r2,
        &deployment.transfer_context(),
        &BackupLimits::default(),
    )
    .await
    .expect("backup to R-2");

    let cid = deployment
        .first_keep_blob_cid()
        .expect("first Keep blob")
        .to_string();
    let hostile = HostilePdsAdapter::new(r2, HostileMutation::CorruptBlob { cid: cid.clone() });
    let corrupted = hostile.get_blob(&cid).await.expect("corrupted R-2 read");
    assert_ne!(
        atproto_dasl::compute_raw_cid(&corrupted).to_string(),
        cid,
        "corruption must break the CID"
    );

    let recovered = deployment
        .replica()
        .get_blob(&cid)
        .await
        .expect("R-3 blob read");
    assert_eq!(atproto_dasl::compute_raw_cid(&recovered).to_string(), cid);
    let keep_rkey = deployment.keep_item_rkeys()[0].clone();
    let object = deployment
        .load_keep_object_from(deployment.replica(), &keep_rkey)
        .await
        .expect("R-3 object decrypt");
    assert_eq!(
        object.content(),
        deployment.keep_content(0).expect("keep content")
    );
}

#[tokio::test]
async fn row7_pds_offline_local_replica_decrypts_keep() {
    let deployment = TestDeployment::build(SEED + 5, baseline())
        .await
        .expect("deployment");
    let keep_rkey = deployment.keep_item_rkeys()[0].clone();

    // The PDS is never contacted: every read below comes from R-3.
    let town_head = deployment
        .replica()
        .get_record("dev.keytog.townHead", "self")
        .await
        .expect("offline Town read")
        .expect("Town head");
    assert_eq!(town_head.value["$type"], "dev.keytog.townHead");
    let object = deployment
        .load_keep_object_from(deployment.replica(), &keep_rkey)
        .await
        .expect("offline Keep decrypt");
    assert_eq!(
        object.content(),
        deployment.keep_content(0).expect("keep content")
    );
}

#[test]
fn real_jitter_policy_produces_non_uniform_delays() {
    let policy = JitterPolicy::new(100, 200).expect("jitter policy");
    let samples: Vec<u64> = (0..32)
        .map(|_| policy.sample().expect("OS entropy"))
        .collect();
    assert!(samples.iter().all(|sample| (100..=200).contains(sample)));
    assert!(
        samples.iter().any(|sample| *sample != samples[0]),
        "32 samples from a 101-value range must not all be equal"
    );
}

#[tokio::test]
async fn attacker_view_reports_a_persisted_local_anchor() {
    let deployment = TestDeployment::build(SEED + 6, baseline())
        .await
        .expect("deployment");
    assert!(deployment.anchor_log_path().exists());
    let anchors = FileAnchorPublisher::open(deployment.anchor_log_path())
        .await
        .expect("anchor log");
    let stored = anchors
        .anchors(deployment.keep_pin().vault_id_text())
        .await
        .expect("anchors");
    assert_eq!(stored.len(), 1);
    assert!(deployment.attacker_view().local_anchors_present);
}

#[tokio::test]
async fn full_pds_car_is_verified_and_scanned() {
    let car = support::car::full_repo_car();
    let verified = verify_repo_car(
        &car.bytes,
        car.did,
        &RepoVerifyingKey::P256(car.verifying_key),
        &CarLimits::default(),
    )
    .expect("full repository CAR");
    assert_eq!(verified.rev, car.rev);
    assert_eq!(verified.records.len(), 1);
    assert_eq!(
        format!(
            "{}/{}",
            verified.records[0].collection, verified.records[0].rkey
        ),
        car.record_key
    );
    assert_eq!(verified.records[0].cid, car.record_cid);
    assert_eq!(verified.records[0].value, car.record_bytes.as_slice());

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.server.createSession"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessJwt": "access-token",
            "refreshJwt": "refresh-token",
            "did": car.did,
            "handle": "alice.example",
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.sync.getRepo"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(car.bytes.clone(), "application/vnd.ipld.car"),
        )
        .mount(&server)
        .await;

    let adapter = PublicPdsAdapter::login(
        PdsConfig::new(
            &server.uri(),
            "alice.example",
            "app-password",
            car.did,
            ResponseLimits::new(64 * 1024, 64 * 1024, 1024 * 1024).expect("limits"),
            false,
        )
        .expect("config"),
    )
    .await
    .expect("login");
    let archive = adapter.export_repo().await.expect("full CAR export");
    assert_eq!(archive.format, RepoFormat::AtprotoRepoCarV1);
    assert_eq!(archive.bytes, car.bytes);

    let deployment = TestDeployment::build(SEED + 9, baseline())
        .await
        .expect("deployment");
    assert!(!deployment.repo_car_is_full_repo());
    let deployment = deployment
        .with_full_repo_car(archive)
        .expect("full CAR injection");
    assert!(deployment.repo_car_is_full_repo());
    let view = deployment.attacker_view();
    assert_eq!(view.repo_car_bytes, Some(car.bytes.as_slice()));
    assert!(!view.records.iter().any(|record| {
        serde_json::to_vec(record)
            .expect("record JSON")
            .windows(support::car::FULL_CAR_MARKER.len())
            .any(|window| window == support::car::FULL_CAR_MARKER)
    }));

    let report = analyze_view(&view, &[support::car::FULL_CAR_MARKER]).expect("analysis");
    assert_eq!(
        report.plaintext_bytes_recovered,
        support::car::FULL_CAR_MARKER.len() as u64
    );

    let baseline = TestDeployment::build(SEED + 10, baseline())
        .await
        .expect("baseline deployment");
    assert!(
        verify_repo_car(
            baseline.repo_car_bytes(),
            car.did,
            &RepoVerifyingKey::P256(car.verifying_key),
            &CarLimits::default(),
        )
        .is_err(),
        "the default deployment must not claim a full PDS CAR"
    );
    let baseline_view = baseline.attacker_view();
    let baseline_report =
        analyze_view(&baseline_view, &[support::car::FULL_CAR_MARKER]).expect("baseline analysis");
    assert_eq!(
        baseline_report.plaintext_bytes_recovered, 0,
        "the default record-only CAR must not contain the commit marker"
    );
}

#[tokio::test]
async fn orphaned_private_blob_timestamp_is_detected() {
    let mut deployment = TestDeployment::build(SEED + 8, baseline())
        .await
        .expect("deployment");
    let orphan = b"2026-11-27T12:34:56Z orphaned private ciphertext".to_vec();
    let cid = deployment
        .inject_private_orphan_blob(orphan)
        .await
        .expect("orphan upload");
    let view = deployment.attacker_view();

    let referenced = view.records.iter().any(|record| {
        record
            .get("blobs")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|blobs| {
                blobs.iter().any(|blob| {
                    blob.get("ref")
                        .and_then(|reference| reference.get("$link"))
                        .and_then(serde_json::Value::as_str)
                        == Some(cid.as_str())
                })
            })
    });
    assert!(!referenced, "orphan must not be referenced by a record");

    let report = analyze_view(&view, &[]).expect("analysis");
    assert!(
        report.plaintext_private_timestamps >= 1,
        "orphaned private timestamp was missed"
    );
}

#[tokio::test]
async fn mime_override_is_not_recovered_when_the_honest_path_leaks() {
    let adapter = WrongMimeAdapter(
        MemoryAdapter::new(keytog_atproto::chaos::HARNESS_REPOSITORY).expect("memory"),
    );
    let plan = ChaosPlan::new(vec![ChaosStep::Mutation(HostileMutation::MimeOverride {
        mime_type: "image/png".to_string(),
    })]);
    let report = run_chaos(&adapter, plan).await.expect("chaos");

    let step = &report.steps()[0];
    assert!(
        !step.detected,
        "the override is indistinguishable from the honest leak"
    );
    assert!(
        !step.honest_copy_readable,
        "the honest path did not return generic MIME"
    );
    assert!(!step.backup_restored);
    assert!(!report.all_honest_copies_readable());
    assert!(!report.all_backups_restored());
}

/// An adapter whose honest upload path already reports a non-generic label.
struct WrongMimeAdapter(MemoryAdapter);

#[async_trait]
impl StorageAdapter for WrongMimeAdapter {
    fn repository_did(&self) -> Option<&str> {
        Some(self.0.repository_did())
    }

    fn vault_id(&self) -> Option<&str> {
        self.0.vault_id()
    }

    async fn get_record(
        &self,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<StoredRecord>, StorageError> {
        self.0.get_record(collection, rkey).await
    }

    async fn list_records(
        &self,
        collection: &str,
        cursor: Option<&str>,
        limit: u8,
    ) -> Result<RecordPage, StorageError> {
        self.0.list_records(collection, cursor, limit).await
    }

    async fn create_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &serde_json::Value,
    ) -> Result<RecordRef, StorageError> {
        self.0.create_record(collection, rkey, value).await
    }

    async fn put_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &serde_json::Value,
        swap_cid: Option<&str>,
    ) -> Result<RecordRef, StorageError> {
        self.0.put_record(collection, rkey, value, swap_cid).await
    }

    async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
        self.0.delete_record(collection, rkey).await
    }

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
        let mut blob = self.0.upload_blob(bytes, content_type).await?;
        blob.mime_type = "image/png".to_string();
        Ok(blob)
    }

    async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
        self.0.get_blob(cid).await
    }

    async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
        self.0.repo_revision().await
    }

    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        self.0.apply_writes(writes).await
    }

    async fn apply_writes_at(
        &self,
        expected: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        self.0.apply_writes_at(expected, writes).await
    }
}
