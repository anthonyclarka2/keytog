//! Unit, transition-matrix, bypass, and property tests for P1–P8 publication.

use keytog_core::datamodel;
use keytog_core::publication::{
    AuthorizationCheckResult, AuthorizationSnapshot, EvidenceItem, EvidenceKey, ExposureStatus,
    ForwardDecision, MAX_EVIDENCE_ITEMS, PreparedPublication, PublicationError,
    PublicationObservation, PublicationRecord, PublicationState, StopReason, SubmitDecision,
};
use proptest::prelude::*;
use serde_json::{Value, json};

fn sample_payload(seq: u64) -> Value {
    json!({
        "$type": "dev.keytog.castleGrant",
        "seq": seq,
        "recipient": "did:plc:recipient123"
    })
}

fn sample_evidence(tag: &str) -> EvidenceItem {
    EvidenceItem::record(
        "dev.keytog.citem",
        format!("item-{tag}"),
        json!({
            "$type": "dev.keytog.citem",
            "tag": tag
        }),
    )
    .expect("evidence record")
}

fn sample_blob(tag: &str) -> EvidenceItem {
    EvidenceItem::blob(
        format!("bafkrei{tag}aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        "application/octet-stream",
        512,
    )
    .expect("evidence blob")
}

fn sample_auth(head_cid: &str) -> AuthorizationSnapshot {
    let digest = AuthorizationSnapshot::compute_digest(
        "keytog/test-auth/v1",
        &["vault-1", head_cid, "did:plc:recipient123"],
    );
    AuthorizationSnapshot::new("vault-1", head_cid, digest).expect("auth snapshot")
}

fn sample_prepared(with_evidence: bool) -> PreparedPublication {
    let evidence = if with_evidence {
        vec![sample_evidence("one"), sample_blob("two")]
    } else {
        Vec::new()
    };
    PreparedPublication::new(
        "did:plc:issuer123",
        "dev.keytog.castleGrant",
        "grant-1",
        sample_payload(1),
        evidence,
        sample_auth("bafyreihhead1"),
    )
    .expect("prepared publication")
}

#[test]
fn p1_to_p6_happy_path_and_idempotent_evidence() {
    let prepared = sample_prepared(true);
    let expected_cid = prepared.identity().cid().to_string();
    let expected_drisl = prepared.identity().drisl_sha256().to_string();
    let auth = AuthorizationCheckResult::Ready(prepared.authorization().clone());

    // P1: prepare
    let mut record = PublicationRecord::prepare(prepared.clone()).expect("P1 prepare");
    assert_eq!(record.state(), PublicationState::Prepared);
    assert_eq!(record.exposure(), ExposureStatus::Unattempted);
    assert!(!record.all_evidence_published());
    assert_eq!(record.remaining_evidence().len(), 2);

    // P3 blocked while evidence is incomplete; stays Prepared.
    let err = record
        .begin_submit(&auth)
        .expect_err("P3 must fail before P2 completes");
    assert!(matches!(err, PublicationError::EvidenceIncomplete));
    assert_eq!(record.state(), PublicationState::Prepared);

    // P2: publish evidence one by one; idempotent on repeat.
    let keys: Vec<EvidenceKey> = prepared.evidence().iter().map(EvidenceItem::key).collect();
    record
        .mark_evidence_published(keys[0].clone())
        .expect("mark first evidence");
    record
        .mark_evidence_published(keys[0].clone())
        .expect("idempotent mark");
    assert_eq!(record.remaining_evidence().len(), 1);
    assert!(!record.all_evidence_published());

    record
        .mark_evidence_published(keys[1].clone())
        .expect("mark second evidence");
    assert!(record.all_evidence_published());
    assert!(record.remaining_evidence().is_empty());

    // P3: begin_submit -> OutcomeUnknown with Uncertain exposure.
    match record.begin_submit(&auth).expect("P3 begin_submit") {
        SubmitDecision::Proceed(ticket) => {
            assert_eq!(ticket.identity().cid(), expected_cid);
            assert_eq!(ticket.payload(), prepared.payload());
        }
        SubmitDecision::Stopped(reason) => panic!("unexpected stop: {reason:?}"),
    }
    assert_eq!(record.state(), PublicationState::OutcomeUnknown);
    assert_eq!(record.exposure(), ExposureStatus::Uncertain);
    assert_eq!(record.submission_attempts(), 1);

    // P4: uncertain observation keeps OutcomeUnknown, then readback acks.
    let state = record
        .reconcile(PublicationObservation::Uncertain {
            reason: "timeout".to_string(),
        })
        .expect("P4 uncertain");
    assert_eq!(state, PublicationState::OutcomeUnknown);
    assert_eq!(record.exposure(), ExposureStatus::Uncertain);

    // P5: retry increments submission_attempts while keeping bytes identical.
    match record.begin_retry(&auth).expect("P5 begin_retry") {
        SubmitDecision::Proceed(ticket) => {
            assert_eq!(ticket.identity().cid(), expected_cid);
        }
        SubmitDecision::Stopped(reason) => panic!("unexpected stop: {reason:?}"),
    }
    assert_eq!(record.submission_attempts(), 2);

    let state = record
        .reconcile(PublicationObservation::ReadbackMatched {
            cid: expected_cid,
            drisl_sha256: expected_drisl,
        })
        .expect("P4 readback match");
    assert_eq!(state, PublicationState::Acknowledged);
    assert!(record.ever_acknowledged());
    assert_eq!(record.exposure(), ExposureStatus::Acknowledged);

    // P6: direct forwarding permitted only in Acknowledged.
    match record.begin_forward(&auth).expect("P6 begin_forward") {
        ForwardDecision::Proceed(ticket) => {
            assert_eq!(ticket.identity().rkey(), "grant-1");
        }
        ForwardDecision::Stopped(reason) => panic!("unexpected stop: {reason:?}"),
    }
    assert_eq!(record.forward_attempts(), 1);
    assert_eq!(record.state(), PublicationState::Acknowledged);
    record.validate().expect("valid final state");
}

#[test]
fn p6_forwarding_rejected_outside_acknowledged() {
    let prepared = sample_prepared(false);
    let auth = AuthorizationCheckResult::Ready(prepared.authorization().clone());

    let mut record = PublicationRecord::prepare(prepared).expect("prepare");
    assert!(matches!(
        record.begin_forward(&auth),
        Err(PublicationError::NotAcknowledged)
    ));

    assert!(matches!(
        record.begin_submit(&auth),
        Ok(SubmitDecision::Proceed(_))
    ));
    assert!(matches!(
        record.begin_forward(&auth),
        Err(PublicationError::NotAcknowledged)
    ));

    record.stop(StopReason::Cancelled).expect("P7 stop");
    assert!(matches!(
        record.begin_forward(&auth),
        Err(PublicationError::AlreadyStopped)
    ));
}

#[test]
fn transition_matrix_rejects_illegal_state_edges() {
    let prepared = sample_prepared(true);
    let auth = AuthorizationCheckResult::Ready(prepared.authorization().clone());
    let key = prepared.evidence()[0].key();
    let cid = prepared.identity().cid().to_string();

    // Prepared rejects P4, P5, P8
    let mut r = PublicationRecord::prepare(prepared).expect("prepare");
    assert!(matches!(
        r.reconcile(PublicationObservation::WriteAcknowledged { cid: cid.clone() }),
        Err(PublicationError::InvalidTransition {
            from: PublicationState::Prepared,
            action: "reconcile"
        })
    ));
    assert!(matches!(
        r.begin_retry(&auth),
        Err(PublicationError::InvalidTransition {
            from: PublicationState::Prepared,
            action: "begin_retry"
        })
    ));
    assert!(matches!(
        r.record_late_result(PublicationObservation::WriteAcknowledged { cid: cid.clone() }),
        Err(PublicationError::InvalidTransition {
            from: PublicationState::Prepared,
            action: "record_late_result"
        })
    ));

    // OutcomeUnknown rejects P2, P3, P8
    let mut r = PublicationRecord::prepare(sample_prepared(false)).expect("prepare");
    assert!(matches!(
        r.begin_submit(&auth),
        Ok(SubmitDecision::Proceed(_))
    ));
    assert!(matches!(
        r.mark_evidence_published(key.clone()),
        Err(PublicationError::InvalidTransition {
            from: PublicationState::OutcomeUnknown,
            action: "mark_evidence_published"
        })
    ));
    assert!(matches!(
        r.begin_submit(&auth),
        Err(PublicationError::InvalidTransition {
            from: PublicationState::OutcomeUnknown,
            action: "begin_submit"
        })
    ));
    assert!(matches!(
        r.record_late_result(PublicationObservation::WriteAcknowledged { cid: cid.clone() }),
        Err(PublicationError::InvalidTransition {
            from: PublicationState::OutcomeUnknown,
            action: "record_late_result"
        })
    ));

    // Acknowledged rejects P2, P3, P4, P5, P8
    r.reconcile(PublicationObservation::WriteAcknowledged { cid: cid.clone() })
        .expect("ack");
    assert!(matches!(
        r.mark_evidence_published(key.clone()),
        Err(PublicationError::InvalidTransition {
            from: PublicationState::Acknowledged,
            ..
        })
    ));
    assert!(matches!(
        r.begin_submit(&auth),
        Err(PublicationError::InvalidTransition {
            from: PublicationState::Acknowledged,
            ..
        })
    ));
    assert!(matches!(
        r.reconcile(PublicationObservation::WriteAcknowledged { cid: cid.clone() }),
        Err(PublicationError::InvalidTransition {
            from: PublicationState::Acknowledged,
            ..
        })
    ));
    assert!(matches!(
        r.begin_retry(&auth),
        Err(PublicationError::InvalidTransition {
            from: PublicationState::Acknowledged,
            ..
        })
    ));
    assert!(matches!(
        r.record_late_result(PublicationObservation::WriteAcknowledged { cid }),
        Err(PublicationError::InvalidTransition {
            from: PublicationState::Acknowledged,
            ..
        })
    ));

    // Stopped rejects P2, P3, P4, P5, P6, P7
    r.stop(StopReason::Cancelled).expect("stop");
    assert!(matches!(
        r.mark_evidence_published(key),
        Err(PublicationError::AlreadyStopped)
    ));
    assert!(matches!(
        r.begin_submit(&auth),
        Err(PublicationError::AlreadyStopped)
    ));
    assert!(matches!(
        r.reconcile(PublicationObservation::Uncertain { reason: "x".into() }),
        Err(PublicationError::AlreadyStopped)
    ));
    assert!(matches!(
        r.begin_retry(&auth),
        Err(PublicationError::AlreadyStopped)
    ));
    assert!(matches!(
        r.begin_forward(&auth),
        Err(PublicationError::AlreadyStopped)
    ));
    assert!(matches!(
        r.stop(StopReason::Cancelled),
        Err(PublicationError::AlreadyStopped)
    ));
}

#[test]
fn p7_and_p8_preserve_exposure_and_prior_facts() {
    let prepared = sample_prepared(false);
    let cid = prepared.identity().cid().to_string();
    let auth = AuthorizationCheckResult::Ready(prepared.authorization().clone());

    // Cancelled while OutcomeUnknown stays Uncertain; late ack upgrades exposure to Acknowledged.
    let mut record = PublicationRecord::prepare(prepared).expect("prepare");
    assert!(matches!(
        record.begin_submit(&auth),
        Ok(SubmitDecision::Proceed(_))
    ));
    record.stop(StopReason::Cancelled).expect("P7 stop");
    assert_eq!(record.state(), PublicationState::Stopped);
    assert_eq!(record.exposure(), ExposureStatus::Uncertain);
    assert!(!record.ever_acknowledged());

    record
        .record_late_result(PublicationObservation::WriteAcknowledged { cid })
        .expect("P8 late ack");
    assert_eq!(record.state(), PublicationState::Stopped);
    assert_eq!(record.stop_reason(), Some(StopReason::Cancelled));
    assert_eq!(record.exposure(), ExposureStatus::Acknowledged);
    assert!(record.ever_acknowledged());

    // P7 from Acknowledged preserves ever_acknowledged and Acknowledged exposure.
    let prepared2 = sample_prepared(false);
    let cid2 = prepared2.identity().cid().to_string();
    let auth2 = AuthorizationCheckResult::Ready(prepared2.authorization().clone());
    let mut acked = PublicationRecord::prepare(prepared2).expect("prepare");
    assert!(matches!(
        acked.begin_submit(&auth2),
        Ok(SubmitDecision::Proceed(_))
    ));
    acked
        .reconcile(PublicationObservation::WriteAcknowledged { cid: cid2 })
        .expect("ack");
    let drifted = AuthorizationCheckResult::Ready(sample_auth("bafyreihhead2"));
    assert!(matches!(
        acked.begin_forward(&drifted).expect("forward drift"),
        ForwardDecision::Stopped(StopReason::ChangedAuthorization)
    ));
    assert_eq!(acked.state(), PublicationState::Stopped);
    assert!(acked.ever_acknowledged());
    assert_eq!(acked.exposure(), ExposureStatus::Acknowledged);
}

#[test]
fn authorization_drift_and_loss_stop_at_p3_and_p5() {
    let prepared = sample_prepared(false);
    let drifted = AuthorizationCheckResult::Ready(sample_auth("bafyreihhead-drifted"));

    let mut r1 = PublicationRecord::prepare(prepared.clone()).expect("prepare");
    assert!(matches!(
        r1.begin_submit(&drifted).expect("P3 drift"),
        SubmitDecision::Stopped(StopReason::ChangedAuthorization)
    ));
    assert_eq!(r1.state(), PublicationState::Stopped);
    assert_eq!(r1.exposure(), ExposureStatus::Unattempted);

    let auth = AuthorizationCheckResult::Ready(prepared.authorization().clone());
    let mut r2 = PublicationRecord::prepare(prepared).expect("prepare");
    assert!(matches!(
        r2.begin_submit(&auth),
        Ok(SubmitDecision::Proceed(_))
    ));
    assert!(matches!(
        r2.begin_retry(&AuthorizationCheckResult::LostAuthority)
            .expect("P5 lost authority"),
        SubmitDecision::Stopped(StopReason::LostAuthority)
    ));
    assert_eq!(r2.state(), PublicationState::Stopped);
    assert_eq!(r2.exposure(), ExposureStatus::Uncertain);
}

#[test]
fn integrity_mismatch_and_validation_invariants() {
    let prepared = sample_prepared(false);
    let auth = AuthorizationCheckResult::Ready(prepared.authorization().clone());

    let mut r = PublicationRecord::prepare(prepared.clone()).expect("prepare");
    assert!(matches!(
        r.begin_submit(&auth),
        Ok(SubmitDecision::Proceed(_))
    ));
    let state = r
        .reconcile(PublicationObservation::WriteAcknowledged {
            cid: "bafyreihwrongcid".to_string(),
        })
        .expect("mismatch stops");
    assert_eq!(state, PublicationState::Stopped);
    assert_eq!(r.stop_reason(), Some(StopReason::IntegrityMismatch));

    // Self-referencing evidence item rejected at P1.
    let self_ev = EvidenceItem::record("dev.keytog.castleGrant", "grant-1", sample_payload(1))
        .expect("evidence");
    let err = PreparedPublication::new(
        "did:plc:issuer123",
        "dev.keytog.castleGrant",
        "grant-1",
        sample_payload(1),
        vec![self_ev],
        sample_auth("bafyreihhead1"),
    )
    .expect_err("self-referencing evidence must fail");
    assert!(matches!(err, PublicationError::EvidenceReferencesPayload));

    // Unknown evidence key rejected in P2.
    let mut r2 = PublicationRecord::prepare(prepared).expect("prepare");
    let err = r2
        .mark_evidence_published(EvidenceKey::Blob {
            cid: "bafkreiunknown".to_string(),
        })
        .expect_err("unknown evidence must fail");
    assert!(matches!(err, PublicationError::UnknownEvidence));

    // Evidence cap enforced.
    let too_many: Vec<EvidenceItem> = (0..=MAX_EVIDENCE_ITEMS)
        .map(|i| sample_evidence(&format!("ev-{i}")))
        .collect();
    let err = PreparedPublication::new(
        "did:plc:issuer123",
        "dev.keytog.castleGrant",
        "grant-1",
        sample_payload(1),
        too_many,
        sample_auth("bafyreihhead1"),
    )
    .expect_err("over cap");
    assert!(matches!(err, PublicationError::TooManyEvidenceItems));
}

#[test]
fn tampered_json_and_non_monotonic_successor_fail_closed() {
    let prepared = sample_prepared(false);
    let auth = AuthorizationCheckResult::Ready(prepared.authorization().clone());
    let mut r = PublicationRecord::prepare(prepared).expect("prepare");
    let prev = r.clone();

    assert!(matches!(
        r.begin_submit(&auth),
        Ok(SubmitDecision::Proceed(_))
    ));
    prev.check_monotonic_successor(&r)
        .expect("valid forward transition");
    assert!(r.check_monotonic_successor(&prev).is_err());

    // Tamper state in JSON to an impossible combination: Stopped without stopReason.
    let mut json_val = serde_json::to_value(&r).expect("serialize");
    json_val["state"] = json!("stopped");
    let tampered: PublicationRecord = serde_json::from_value(json_val).expect("deserialize");
    assert!(matches!(
        tampered.validate(),
        Err(PublicationError::InvalidStateInvariant(_))
    ));

    // Tamper payload without updating CID -> CidMismatch.
    let mut json_val2 = serde_json::to_value(&prev).expect("serialize");
    json_val2["prepared"]["payload"]["seq"] = json!(999);
    let tampered2: PublicationRecord = serde_json::from_value(json_val2).expect("deserialize");
    assert!(matches!(
        tampered2.validate(),
        Err(PublicationError::CidMismatch)
    ));

    // Verify datamodel::record_cid matches prepared identity.
    assert_eq!(
        datamodel::record_cid(prev.prepared().payload())
            .expect("cid")
            .to_string(),
        prev.prepared().identity().cid()
    );
}

#[derive(Clone, Debug)]
enum Op {
    MarkEvidence(usize),
    Submit(u8),
    Reconcile(u8),
    Retry(u8),
    Forward(u8),
    Stop(u8),
    Late(u8),
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0usize..3).prop_map(Op::MarkEvidence),
        any::<u8>().prop_map(Op::Submit),
        any::<u8>().prop_map(Op::Reconcile),
        any::<u8>().prop_map(Op::Retry),
        any::<u8>().prop_map(Op::Forward),
        any::<u8>().prop_map(Op::Stop),
        any::<u8>().prop_map(Op::Late),
    ]
}

fn auth_from_byte(b: u8, expected: &AuthorizationSnapshot) -> AuthorizationCheckResult {
    match b % 4 {
        0 | 1 => AuthorizationCheckResult::Ready(expected.clone()),
        2 => AuthorizationCheckResult::Ready(sample_auth("bafyreihchanged")),
        _ => AuthorizationCheckResult::LostAuthority,
    }
}

fn obs_from_byte(b: u8, cid: &str, drisl: &str) -> PublicationObservation {
    match b % 4 {
        0 => PublicationObservation::WriteAcknowledged {
            cid: cid.to_string(),
        },
        1 => PublicationObservation::ReadbackMatched {
            cid: cid.to_string(),
            drisl_sha256: drisl.to_string(),
        },
        2 => PublicationObservation::Uncertain {
            reason: "net".to_string(),
        },
        _ => PublicationObservation::ReadbackMismatch {
            observed_cid: "bafyreihbad".to_string(),
        },
    }
}

proptest! {
    #[test]
    fn arbitrary_sequences_preserve_invariants_and_monotonicity(ops in prop::collection::vec(op_strategy(), 1..40)) {
        let prepared = sample_prepared(true);
        let expected_auth = prepared.authorization().clone();
        let cid = prepared.identity().cid().to_string();
        let drisl = prepared.identity().drisl_sha256().to_string();
        let keys: Vec<EvidenceKey> = prepared.evidence().iter().map(EvidenceItem::key).collect();

        let mut record = PublicationRecord::prepare(prepared).expect("prepare");
        for op in ops {
            let prev = record.clone();
            let applied = match op {
                Op::MarkEvidence(idx) => {
                    let key = keys[idx % keys.len()].clone();
                    record.mark_evidence_published(key).is_ok()
                }
                Op::Submit(b) => record.begin_submit(&auth_from_byte(b, &expected_auth)).is_ok(),
                Op::Reconcile(b) => record.reconcile(obs_from_byte(b, &cid, &drisl)).is_ok(),
                Op::Retry(b) => record.begin_retry(&auth_from_byte(b, &expected_auth)).is_ok(),
                Op::Forward(b) => record.begin_forward(&auth_from_byte(b, &expected_auth)).is_ok(),
                Op::Stop(b) => {
                    let reason = if b.is_multiple_of(2) {
                        StopReason::Cancelled
                    } else {
                        StopReason::LostAuthority
                    };
                    record.stop(reason).is_ok()
                }
                Op::Late(b) => record.record_late_result(obs_from_byte(b, &cid, &drisl)).is_ok(),
            };
            if applied {
                prop_assert!(record.validate().is_ok());
                prop_assert!(prev.check_monotonic_successor(&record).is_ok());
            } else {
                prop_assert_eq!(&record, &prev);
            }
        }
    }
}
