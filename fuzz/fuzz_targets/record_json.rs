#![no_main]

use keytog_core::castle::{
    CastleEpochLink, CastleHead, Cenvelope, Citem, DeviceEnvelope, Grant, PukRotation,
};
use keytog_core::datamodel;
use keytog_core::keep::{KeepEpochLink, KeepHead, KeepIndex, Kenvelope, Kitem};
use keytog_core::town::{PublisherDelegation, TownAnchor, TownEntry, TownHead, TownManifest};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(record) = serde_json::from_slice::<TownManifest>(data) {
        let _ = record.record_cid();
    }
    if let Ok(record) = serde_json::from_slice::<TownEntry>(data) {
        let _ = record.record_cid();
    }
    if let Ok(record) = serde_json::from_slice::<TownHead>(data) {
        let _ = record.record_cid();
    }
    if let Ok(record) = serde_json::from_slice::<TownAnchor>(data) {
        let _ = record.record_cid();
    }
    if let Ok(record) = serde_json::from_slice::<PublisherDelegation>(data) {
        let _ = record.record_cid();
    }

    if let Ok(record) = serde_json::from_slice::<Citem>(data) {
        let _ = record.record_type();
    }
    if let Ok(record) = serde_json::from_slice::<Grant>(data) {
        let _ = record.record_type();
    }
    if let Ok(record) = serde_json::from_slice::<Cenvelope>(data) {
        let _ = record.record_type();
    }
    if let Ok(record) = serde_json::from_slice::<DeviceEnvelope>(data) {
        let _ = record.record_type();
    }
    if let Ok(record) = serde_json::from_slice::<PukRotation>(data) {
        let _ = record.record_type();
    }
    if let Ok(record) = serde_json::from_slice::<CastleEpochLink>(data) {
        let _ = record.record_type();
    }
    if let Ok(record) = serde_json::from_slice::<CastleHead>(data) {
        let _ = record.record_cid();
    }

    if let Ok(record) = serde_json::from_slice::<Kitem>(data) {
        let _ = record.record_cid();
    }
    if let Ok(record) = serde_json::from_slice::<Kenvelope>(data) {
        let _ = record.record_type();
    }
    if let Ok(record) = serde_json::from_slice::<KeepEpochLink>(data) {
        let _ = record.record_type();
    }
    if let Ok(record) = serde_json::from_slice::<KeepHead>(data) {
        let _ = record.record_cid();
    }
    if let Ok(record) = serde_json::from_slice::<KeepIndex>(data) {
        let _ = record.record_cid();
    }

    // The same data model conversion the record CIDs use, on arbitrary JSON.
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        let _ = datamodel::record_cid(&value);
    }
});
