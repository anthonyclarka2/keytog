//! Fault-injecting `StorageAdapter` wrapper for hostile-PDS tests.
//!
//! The wrapper applies exactly one configured mutation and records every byte
//! it returns to the caller. Tests assert that the verifier rejects the
//! mutation, not that the wrapper silently repaired it.

use std::sync::Mutex;

use async_trait::async_trait;
use serde_json::Value;

use crate::storage::{
    BlobRef, RecordPage, RecordRef, RecordWrite, StorageAdapter, StorageError, StoreRevision,
    StoredRecord, validate_rkey,
};

const ENTRY_COLLECTION: &str = "dev.keytog.entry";
const MANIFEST_COLLECTION: &str = "dev.keytog.manifest";
const HEAD_COLLECTION: &str = "dev.keytog.townHead";
const CASTLE_HEAD_COLLECTION: &str = "dev.keytog.castleHead";
const CASTLE_HEAD_TYPE: &str = "dev.keytog.castleHead";
const KEEP_HEAD_COLLECTION: &str = "dev.keytog.keepHead";
const KEEP_HEAD_TYPE: &str = "dev.keytog.keepHead";

/// Maximum bytes retained in the `recorded` observation log.
///
/// The log keeps the most recent entries (including one separator byte each),
/// discards the oldest when appending would exceed this cap, and truncates a
/// single oversized entry to the cap. It exists only for tests; it is not a
/// production audit log. (`SM-15`)
pub const MAX_RECORDED_BYTES: usize = 64 * 1024;

/// Maximum number of head snapshots retained for truncation mutations.
///
/// The history keeps the most recent entries; older entries are discarded so a
/// long test cannot grow the wrapper without bound. (`SM-15`)
pub const MAX_HEAD_HISTORY: usize = 64;

const _: () = assert!(MAX_RECORDED_BYTES > 0 && MAX_HEAD_HISTORY > 0);

/// A record path inside a repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordPath {
    /// Collection NSID.
    pub collection: String,
    /// Record key.
    pub rkey: String,
}

impl RecordPath {
    /// Builds a record path.
    #[must_use]
    pub fn new(collection: &str, rkey: &str) -> Self {
        Self {
            collection: collection.to_string(),
            rkey: rkey.to_string(),
        }
    }

    fn matches(&self, collection: &str, rkey: &str) -> bool {
        self.collection == collection && self.rkey == rkey
    }
}

/// One hostile mutation.
#[derive(Clone, Debug)]
pub enum HostileMutation {
    /// Flip a payload byte after signing.
    FlipPayload {
        /// Target collection.
        collection: String,
        /// Target record key.
        rkey: String,
    },
    /// Remove the `signatures` array.
    StripSignatures {
        /// Target collection.
        collection: String,
        /// Target record key.
        rkey: String,
    },
    /// Replace the manifest with another value.
    SwapManifest {
        /// Replacement manifest value.
        value: Value,
    },
    /// Hide the entry with this sequence number.
    DeleteMiddleEntry {
        /// Entry sequence to hide.
        seq: u64,
    },
    /// Return an older signed `TownHead` with this entry sequence.
    TruncateHead {
        /// Older entry sequence to return.
        seq: u64,
    },
    /// Change only the returned AT-URI record key.
    RelocateRkey {
        /// Original path.
        from: RecordPath,
        /// Replacement record key.
        to: String,
    },
    /// Replace the MIME type returned by an upload.
    MimeOverride {
        /// Replacement MIME type.
        mime_type: String,
    },
    /// Hide one Castle record.
    DeleteCastleRecord {
        /// Target collection.
        collection: String,
        /// Target record key.
        rkey: String,
    },
    /// Return an older signed Castle head with this sequence.
    TruncateCastleHead {
        /// Older head sequence to return.
        head_seq: u64,
    },
    /// Rewrite a Castle envelope's PUK identifier and generation.
    StaleCastleEnvelope {
        /// Target collection.
        collection: String,
        /// Target record key.
        rkey: String,
        /// Replacement PUK identifier.
        puk_id: String,
        /// Replacement PUK generation.
        puk_generation: u64,
    },
    /// Rewrite a Castle grant's object identifier.
    SwapGrant {
        /// Target collection.
        collection: String,
        /// Target record key.
        rkey: String,
        /// Replacement object identifier.
        object_id: String,
    },
    /// Hide one Keep record.
    DeleteKeepRecord {
        /// Target collection.
        collection: String,
        /// Target record key.
        rkey: String,
    },
    /// Return an older signed Keep head with this sequence.
    TruncateKeepHead {
        /// Older head sequence to return.
        head_seq: u64,
    },
    /// Replace the singleton Keep index with another value.
    SwapKeepIndex {
        /// Replacement record value.
        value: Value,
    },
    /// Rewrite one field of a Keep record.
    SwapKeepField {
        /// Target collection.
        collection: String,
        /// Target record key.
        rkey: String,
        /// JSON field name.
        field: String,
        /// Replacement value.
        value: Value,
    },
    /// Serve another record's value under a Keep path.
    SubstituteKeepRecord {
        /// Target collection.
        collection: String,
        /// Target record key.
        rkey: String,
        /// Donor collection.
        donor_collection: String,
        /// Donor record key.
        donor_rkey: String,
    },
    /// Return corrupted bytes for one blob.
    ///
    /// The target is the raw blob CID. The wrapper flips the first byte of the
    /// stored value, so the bytes no longer hash to the requested CID. An empty
    /// stored blob is reported as [`StorageError::CidMismatch`] instead.
    CorruptBlob {
        /// Raw blob CID to corrupt.
        cid: String,
    },
}

/// A wrapper that applies one mutation to a backing adapter.
#[derive(Debug)]
pub struct HostilePdsAdapter<A: StorageAdapter> {
    inner: A,
    mutation: HostileMutation,
    recorded: Mutex<Vec<Vec<u8>>>,
    heads: Mutex<Vec<Value>>,
}

impl<A: StorageAdapter> HostilePdsAdapter<A> {
    /// Wraps `inner` with one mutation.
    #[must_use]
    pub fn new(inner: A, mutation: HostileMutation) -> Self {
        Self {
            inner,
            mutation,
            recorded: Mutex::new(Vec::new()),
            heads: Mutex::new(Vec::new()),
        }
    }

    /// Returns the most recent recorded entries as newline-delimited JSON.
    ///
    /// The returned buffer is at most [`MAX_RECORDED_BYTES`] bytes; the newest
    /// entries are kept and an oversized entry is truncated.
    #[must_use]
    pub fn recorded_bytes(&self) -> Vec<u8> {
        self.recorded
            .lock()
            .map(|recorded| {
                let mut bytes = Vec::new();
                for entry in &*recorded {
                    bytes.extend_from_slice(entry);
                    bytes.push(b'\n');
                }
                bytes
            })
            .unwrap_or_default()
    }

    /// Clears the recorded byte log.
    pub fn clear_recorded(&self) {
        if let Ok(mut recorded) = self.recorded.lock() {
            recorded.clear();
        }
    }

    /// Returns the backing adapter.
    #[must_use]
    pub fn inner(&self) -> &A {
        &self.inner
    }

    /// Seeds the head history used by [`HostileMutation::TruncateHead`].
    ///
    /// Tests that populate a backing adapter before wrapping it use this to
    /// make an older signed head available to the mutation.
    pub fn observe_head(&self, value: &Value) {
        self.remember_head(HEAD_COLLECTION, value);
    }

    /// Seeds the Keep head history used by [`HostileMutation::TruncateKeepHead`].
    pub fn observe_keep_head(&self, value: &Value) {
        self.remember_head(KEEP_HEAD_COLLECTION, value);
    }

    /// Seeds the Castle head history used by [`HostileMutation::TruncateCastleHead`].
    pub fn observe_castle_head(&self, value: &Value) {
        self.remember_head(CASTLE_HEAD_COLLECTION, value);
    }

    fn record<T: serde::Serialize>(&self, value: &T) {
        let Ok(mut bytes) = serde_json::to_vec(value) else {
            return;
        };
        if bytes.len() >= MAX_RECORDED_BYTES {
            bytes.truncate(MAX_RECORDED_BYTES - 1);
        }
        let Ok(mut recorded) = self.recorded.lock() else {
            return;
        };
        recorded.push(bytes);
        // Count one separator byte per entry so `recorded_bytes` stays within
        // the advertised cap.
        let mut total: usize = recorded.iter().map(|entry| entry.len() + 1).sum();
        while total > MAX_RECORDED_BYTES && recorded.len() > 1 {
            let removed = recorded.remove(0);
            total = total.saturating_sub(removed.len() + 1);
        }
    }

    fn remember_head(&self, collection: &str, value: &Value) {
        let record_type = value.get("$type").and_then(Value::as_str);
        let is_town = collection == HEAD_COLLECTION && record_type == Some("dev.keytog.townHead");
        let is_castle =
            collection == CASTLE_HEAD_COLLECTION && record_type == Some(CASTLE_HEAD_TYPE);
        let is_keep = collection == KEEP_HEAD_COLLECTION && record_type == Some(KEEP_HEAD_TYPE);
        if !is_town && !is_castle && !is_keep {
            return;
        }
        if let Ok(mut heads) = self.heads.lock() {
            if heads.len() >= MAX_HEAD_HISTORY {
                heads.remove(0);
            }
            heads.push(value.clone());
        }
    }

    fn older_head(&self, seq: u64) -> Option<Value> {
        self.heads.lock().ok().and_then(|heads| {
            heads
                .iter()
                .rev()
                .find(|head| head.get("entrySeq").and_then(Value::as_u64) == Some(seq))
                .cloned()
        })
    }

    fn older_keep_head(&self, seq: u64) -> Option<Value> {
        self.heads.lock().ok().and_then(|heads| {
            heads
                .iter()
                .rev()
                .find(|head| {
                    head.get("$type").and_then(Value::as_str) == Some(KEEP_HEAD_TYPE)
                        && head.get("headSeq").and_then(Value::as_u64) == Some(seq)
                })
                .cloned()
        })
    }

    fn older_castle_head(&self, seq: u64) -> Option<Value> {
        self.heads.lock().ok().and_then(|heads| {
            heads
                .iter()
                .rev()
                .find(|head| {
                    head.get("$type").and_then(Value::as_str) == Some(CASTLE_HEAD_TYPE)
                        && head.get("headSeq").and_then(Value::as_u64) == Some(seq)
                })
                .cloned()
        })
    }

    fn mutate_record(
        &self,
        collection: &str,
        rkey: &str,
        mut record: StoredRecord,
    ) -> Option<StoredRecord> {
        match &self.mutation {
            HostileMutation::FlipPayload {
                collection: target_collection,
                rkey: target_rkey,
            } if target_collection == collection && target_rkey == rkey => {
                flip_payload(&mut record.value);
                refresh_cid(&mut record);
            }
            HostileMutation::StripSignatures {
                collection: target_collection,
                rkey: target_rkey,
            } if target_collection == collection && target_rkey == rkey => {
                if let Some(object) = record.value.as_object_mut() {
                    object.remove("signatures");
                }
                refresh_cid(&mut record);
            }
            HostileMutation::SwapManifest { value } => {
                if record.value.get("$type").and_then(Value::as_str) == Some(MANIFEST_COLLECTION) {
                    record.value = value.clone();
                    refresh_cid(&mut record);
                }
            }
            HostileMutation::DeleteMiddleEntry { seq } => {
                if record.value.get("$type").and_then(Value::as_str) == Some(ENTRY_COLLECTION)
                    && record.value.get("seq").and_then(Value::as_u64) == Some(*seq)
                {
                    return None;
                }
            }
            HostileMutation::TruncateHead { seq } => {
                if record.value.get("$type").and_then(Value::as_str) == Some(HEAD_COLLECTION)
                    && record.value.get("entrySeq").and_then(Value::as_u64) != Some(*seq)
                    && let Some(head) = self.older_head(*seq)
                {
                    record.value = head;
                    refresh_cid(&mut record);
                }
            }
            HostileMutation::RelocateRkey { from, to } if from.matches(collection, rkey) => {
                if let Some((repository, _)) = record.uri.strip_prefix("at://")?.split_once('/') {
                    record.uri = format!("at://{repository}/{collection}/{to}");
                }
            }
            HostileMutation::DeleteCastleRecord {
                collection: target_collection,
                rkey: target_rkey,
            } if target_collection == collection && target_rkey == rkey => return None,
            HostileMutation::TruncateCastleHead { head_seq } => {
                if record.value.get("$type").and_then(Value::as_str) == Some(CASTLE_HEAD_TYPE)
                    && record.value.get("headSeq").and_then(Value::as_u64) != Some(*head_seq)
                    && let Some(head) = self.older_castle_head(*head_seq)
                {
                    record.value = head;
                    refresh_cid(&mut record);
                }
            }
            HostileMutation::StaleCastleEnvelope {
                collection: target_collection,
                rkey: target_rkey,
                puk_id,
                puk_generation,
            } if target_collection == collection && target_rkey == rkey => {
                if let Some(object) = record.value.as_object_mut()
                    && matches!(
                        object.get("$type").and_then(Value::as_str),
                        Some("dev.keytog.cenvelope" | "dev.keytog.deviceEnvelope")
                    )
                {
                    object.insert("pukId".to_string(), Value::String(puk_id.clone()));
                    object.insert("pukGeneration".to_string(), json_u64(*puk_generation));
                    refresh_cid(&mut record);
                }
            }
            HostileMutation::SwapGrant {
                collection: target_collection,
                rkey: target_rkey,
                object_id,
            } if target_collection == collection && target_rkey == rkey => {
                if let Some(object) = record.value.as_object_mut()
                    && object.get("$type").and_then(Value::as_str) == Some("dev.keytog.grant")
                {
                    object.insert("objectId".to_string(), Value::String(object_id.clone()));
                    refresh_cid(&mut record);
                }
            }
            HostileMutation::DeleteKeepRecord {
                collection: target_collection,
                rkey: target_rkey,
            } if target_collection == collection && target_rkey == rkey => return None,
            HostileMutation::TruncateKeepHead { head_seq } => {
                if record.value.get("$type").and_then(Value::as_str) == Some(KEEP_HEAD_TYPE)
                    && record.value.get("headSeq").and_then(Value::as_u64) != Some(*head_seq)
                    && let Some(head) = self.older_keep_head(*head_seq)
                {
                    record.value = head;
                    refresh_cid(&mut record);
                }
            }
            HostileMutation::SwapKeepIndex { value } => {
                if record.value.get("$type").and_then(Value::as_str) == Some("dev.keytog.keepIndex")
                {
                    record.value = value.clone();
                    refresh_cid(&mut record);
                }
            }
            HostileMutation::SwapKeepField {
                collection: target_collection,
                rkey: target_rkey,
                field,
                value,
            } if target_collection == collection && target_rkey == rkey => {
                if let Some(object) = record.value.as_object_mut() {
                    object.insert(field.clone(), value.clone());
                    refresh_cid(&mut record);
                }
            }
            HostileMutation::RelocateRkey { .. }
            | HostileMutation::MimeOverride { .. }
            | HostileMutation::DeleteKeepRecord { .. }
            | HostileMutation::SwapKeepField { .. }
            | HostileMutation::SubstituteKeepRecord { .. }
            | HostileMutation::FlipPayload { .. }
            | HostileMutation::StripSignatures { .. }
            | HostileMutation::DeleteCastleRecord { .. }
            | HostileMutation::StaleCastleEnvelope { .. }
            | HostileMutation::SwapGrant { .. }
            | HostileMutation::CorruptBlob { .. } => {}
        }
        Some(record)
    }
}

fn json_u64(value: u64) -> Value {
    Value::Number(value.into())
}

fn refresh_cid(record: &mut StoredRecord) {
    if let Ok(cid) = keytog_core::datamodel::record_cid(&record.value) {
        record.cid = cid.to_string();
    }
}

fn flip_payload(value: &mut Value) {
    let Some(payload) = value.get_mut("payload") else {
        return;
    };
    if !flip_first_string(payload)
        && let Some(object) = payload.as_object_mut()
    {
        object.insert("tampered".to_string(), Value::Bool(true));
    }
}

fn flip_first_string(value: &mut Value) -> bool {
    match value {
        Value::String(text) => {
            let mut bytes = text.clone().into_bytes();
            if let Some(first) = bytes.first_mut() {
                *first ^= 0x01;
                *text = String::from_utf8_lossy(&bytes).into_owned();
                return true;
            }
            false
        }
        Value::Array(items) => items.iter_mut().any(flip_first_string),
        Value::Object(object) => object.values_mut().any(flip_first_string),
        _ => false,
    }
}

#[async_trait]
impl<A: StorageAdapter> StorageAdapter for HostilePdsAdapter<A> {
    fn repository_did(&self) -> Option<&str> {
        self.inner.repository_did()
    }

    fn vault_id(&self) -> Option<&str> {
        self.inner.vault_id()
    }

    async fn get_record(
        &self,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<StoredRecord>, StorageError> {
        let result = match self
            .inner
            .get_record(collection, rkey)
            .await?
            .and_then(|record| self.mutate_record(collection, rkey, record))
        {
            Some(record) => self.substituted(collection, rkey, record).await,
            None => None,
        };
        self.record(&result);
        Ok(result)
    }

    async fn list_records(
        &self,
        collection: &str,
        cursor: Option<&str>,
        limit: u8,
    ) -> Result<RecordPage, StorageError> {
        let page = self.inner.list_records(collection, cursor, limit).await?;
        let mut records = Vec::with_capacity(page.records.len());
        for record in page.records {
            let rkey = record
                .uri
                .rsplit('/')
                .next()
                .ok_or(StorageError::InvalidPath)?
                .to_string();
            validate_rkey(&rkey)?;
            if let Some(record) = self.mutate_record(collection, &rkey, record)
                && let Some(record) = self.substituted(collection, &rkey, record).await
            {
                records.push(record);
            }
        }
        let page = RecordPage {
            records,
            cursor: page.cursor,
        };
        self.record(&page);
        Ok(page)
    }

    async fn create_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
    ) -> Result<RecordRef, StorageError> {
        let result = self.inner.create_record(collection, rkey, value).await;
        if result.is_ok() {
            self.remember_head(collection, value);
        }
        self.record(&result.as_ref().map_err(|error| error.to_string()));
        result
    }

    async fn put_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
        swap_cid: Option<&str>,
    ) -> Result<RecordRef, StorageError> {
        let result = self
            .inner
            .put_record(collection, rkey, value, swap_cid)
            .await;
        if result.is_ok() {
            self.remember_head(collection, value);
        }
        self.record(&result.as_ref().map_err(|error| error.to_string()));
        result
    }

    async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
        let result = self.inner.delete_record(collection, rkey).await;
        self.record(&result.as_ref().map_err(|error| error.to_string()));
        result
    }

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
        let mut result = self.inner.upload_blob(bytes, content_type).await?;
        if let HostileMutation::MimeOverride { mime_type } = &self.mutation {
            result.mime_type.clone_from(mime_type);
        }
        self.record(&result);
        Ok(result)
    }

    async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
        let result = match self.inner.get_blob(cid).await {
            Ok(mut bytes)
                if matches!(
                    &self.mutation,
                    HostileMutation::CorruptBlob { cid: target } if target == cid
                ) =>
            {
                let Some(first) = bytes.first_mut() else {
                    return Err(StorageError::CidMismatch);
                };
                *first ^= 0x01;
                Ok(bytes)
            }
            other => other,
        };
        if let Ok(bytes) = &result {
            self.record(bytes);
        }
        result
    }

    fn supports_atomic_conditional_batch(&self) -> bool {
        self.inner.supports_atomic_conditional_batch()
    }

    async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
        self.inner.repo_revision().await
    }

    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        let result = self.inner.apply_writes(writes).await;
        self.after_batch(&result, writes);
        result
    }

    async fn apply_writes_at(
        &self,
        expected: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        let result = self.inner.apply_writes_at(expected, writes).await;
        self.after_batch(&result, writes);
        result
    }
}

impl<A: StorageAdapter> HostilePdsAdapter<A> {
    async fn substituted(
        &self,
        collection: &str,
        rkey: &str,
        mut record: StoredRecord,
    ) -> Option<StoredRecord> {
        if let HostileMutation::SubstituteKeepRecord {
            collection: target_collection,
            rkey: target_rkey,
            donor_collection,
            donor_rkey,
        } = &self.mutation
            && target_collection == collection
            && target_rkey == rkey
        {
            let donor = self
                .inner
                .get_record(donor_collection, donor_rkey)
                .await
                .ok()
                .flatten()?;
            record.value = donor.value;
            refresh_cid(&mut record);
        }
        Some(record)
    }

    fn after_batch(&self, result: &Result<(), StorageError>, writes: &[RecordWrite]) {
        if result.is_ok() {
            for write in writes {
                match write {
                    RecordWrite::Create {
                        collection, value, ..
                    }
                    | RecordWrite::Put {
                        collection, value, ..
                    } => {
                        self.remember_head(collection, value);
                    }
                    RecordWrite::Delete { .. } => {}
                }
            }
        }
        self.record(&result.as_ref().map_err(|error| error.to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::MemoryAdapter;
    use serde_json::json;

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
    const ENTRY: &str = "dev.keytog.entry";

    #[tokio::test]
    async fn flip_payload_changes_the_record_value_and_is_logged() {
        let inner = MemoryAdapter::new(REPOSITORY).expect("memory");
        inner
            .create_record(
                ENTRY,
                "000000000001",
                &json!({"$type": "dev.keytog.entry", "seq": 1, "payload": {"text": "hello"}}),
            )
            .await
            .expect("create");
        let hostile = HostilePdsAdapter::new(
            inner,
            HostileMutation::FlipPayload {
                collection: ENTRY.to_string(),
                rkey: "000000000001".to_string(),
            },
        );
        let record = hostile
            .get_record(ENTRY, "000000000001")
            .await
            .expect("get")
            .expect("present");
        assert_ne!(record.value["payload"]["text"], "hello");
        assert!(!hostile.recorded_bytes().is_empty());
    }

    #[tokio::test]
    async fn truncate_head_returns_a_previously_written_head() {
        let inner = MemoryAdapter::new(REPOSITORY).expect("memory");
        let hostile = HostilePdsAdapter::new(inner, HostileMutation::TruncateHead { seq: 1 });
        for seq in 1..=2 {
            let value = json!({"$type": "dev.keytog.townHead", "entrySeq": seq});
            if seq == 1 {
                hostile
                    .create_record("dev.keytog.townHead", "self", &value)
                    .await
                    .expect("create");
            } else {
                hostile
                    .put_record("dev.keytog.townHead", "self", &value, None)
                    .await
                    .expect("put");
            }
        }
        let head = hostile
            .get_record("dev.keytog.townHead", "self")
            .await
            .expect("get")
            .expect("present");
        assert_eq!(head.value["entrySeq"], 1);
    }

    #[tokio::test]
    async fn relocate_changes_only_the_uri() {
        let inner = MemoryAdapter::new(REPOSITORY).expect("memory");
        let value = json!({"$type": "dev.keytog.entry", "rkey": "000000000001"});
        let created = inner
            .create_record(ENTRY, "000000000001", &value)
            .await
            .expect("create");
        let hostile = HostilePdsAdapter::new(
            inner,
            HostileMutation::RelocateRkey {
                from: RecordPath::new(ENTRY, "000000000001"),
                to: "000000000099".to_string(),
            },
        );
        let record = hostile
            .get_record(ENTRY, "000000000001")
            .await
            .expect("get")
            .expect("present");
        assert!(record.uri.ends_with("/000000000099"));
        assert_eq!(record.cid, created.cid);
        assert_eq!(record.value, value);
    }

    #[tokio::test]
    async fn castle_mutations_rewrite_or_hide_the_expected_record() {
        let inner = MemoryAdapter::new(REPOSITORY).expect("memory");
        let envelope = json!({
            "$type": "dev.keytog.cenvelope",
            "pukId": "aeaqcaibaeaqcaibaeaqcaibae",
            "pukGeneration": 1,
            "signatures": [],
        });
        let created = inner
            .create_record("dev.keytog.cenvelope", "env", &envelope)
            .await
            .expect("create");
        let hostile = HostilePdsAdapter::new(
            inner,
            HostileMutation::StaleCastleEnvelope {
                collection: "dev.keytog.cenvelope".to_string(),
                rkey: "env".to_string(),
                puk_id: "aeaqcaibaeaqcaibaeaqcaibaf".to_string(),
                puk_generation: 2,
            },
        );
        let record = hostile
            .get_record("dev.keytog.cenvelope", "env")
            .await
            .expect("get")
            .expect("present");
        assert_eq!(record.value["pukGeneration"], 2);
        assert_eq!(record.value["pukId"], "aeaqcaibaeaqcaibaeaqcaibaf");
        assert_ne!(record.cid, created.cid);

        let inner = MemoryAdapter::new(REPOSITORY).expect("memory");
        let grant = json!({
            "$type": "dev.keytog.grant",
            "objectId": "aeaqcaibaeaqcaibaeaqcaibae",
            "signatures": [],
        });
        inner
            .create_record("dev.keytog.grant", "grant", &grant)
            .await
            .expect("create");
        let hostile = HostilePdsAdapter::new(
            inner,
            HostileMutation::SwapGrant {
                collection: "dev.keytog.grant".to_string(),
                rkey: "grant".to_string(),
                object_id: "aeaqcaibaeaqcaibaeaqcaibag".to_string(),
            },
        );
        let record = hostile
            .get_record("dev.keytog.grant", "grant")
            .await
            .expect("get")
            .expect("present");
        assert_eq!(record.value["objectId"], "aeaqcaibaeaqcaibaeaqcaibag");
    }

    #[tokio::test]
    async fn castle_delete_and_truncate_mutations_apply() {
        let inner = MemoryAdapter::new(REPOSITORY).expect("memory");
        inner
            .create_record(
                "dev.keytog.cenvelope",
                "env",
                &json!({"$type": "dev.keytog.cenvelope", "signatures": []}),
            )
            .await
            .expect("create");
        let hostile = HostilePdsAdapter::new(
            inner,
            HostileMutation::DeleteCastleRecord {
                collection: "dev.keytog.cenvelope".to_string(),
                rkey: "env".to_string(),
            },
        );
        assert!(
            hostile
                .get_record("dev.keytog.cenvelope", "env")
                .await
                .expect("get")
                .is_none()
        );
        assert!(!hostile.recorded_bytes().is_empty());

        let inner = MemoryAdapter::new(REPOSITORY).expect("memory");
        let hostile =
            HostilePdsAdapter::new(inner, HostileMutation::TruncateCastleHead { head_seq: 1 });
        for seq in 1..=2 {
            let value = json!({
                "$type": "dev.keytog.castleHead",
                "headSeq": seq,
                "vaultId": "vault",
            });
            if seq == 1 {
                hostile
                    .create_record(CASTLE_HEAD_COLLECTION, "self", &value)
                    .await
                    .expect("create");
            } else {
                hostile
                    .put_record(CASTLE_HEAD_COLLECTION, "self", &value, None)
                    .await
                    .expect("put");
            }
        }
        let head = hostile
            .get_record(CASTLE_HEAD_COLLECTION, "self")
            .await
            .expect("get")
            .expect("present");
        assert_eq!(head.value["headSeq"], 1);
    }

    #[tokio::test]
    async fn corrupt_blob_changes_bytes_and_no_longer_matches_the_cid() {
        let inner = MemoryAdapter::new(REPOSITORY).expect("memory");
        let bytes = b"original blob bytes".to_vec();
        let cid = atproto_dasl::compute_raw_cid(&bytes).to_string();
        inner
            .upload_blob(&bytes, crate::mime::GENERIC_MIME)
            .await
            .expect("upload");
        let hostile =
            HostilePdsAdapter::new(inner, HostileMutation::CorruptBlob { cid: cid.clone() });
        let corrupted = hostile.get_blob(&cid).await.expect("corrupted read");
        assert_ne!(corrupted, bytes);
        assert_ne!(atproto_dasl::compute_raw_cid(&corrupted).to_string(), cid);
        let recorded = hostile.recorded_bytes();
        assert!(!recorded.is_empty());
        assert!(recorded.len() <= MAX_RECORDED_BYTES);
    }

    #[tokio::test]
    async fn oversized_recorded_entries_are_truncated_to_the_cap() {
        let inner = MemoryAdapter::new(REPOSITORY).expect("memory");
        let bytes = vec![0x5A; keytog_core::container::CHUNK_TOTAL_LEN];
        let cid = atproto_dasl::compute_raw_cid(&bytes).to_string();
        inner
            .upload_blob(&bytes, crate::mime::GENERIC_MIME)
            .await
            .expect("upload");
        let hostile =
            HostilePdsAdapter::new(inner, HostileMutation::CorruptBlob { cid: cid.clone() });
        hostile.get_blob(&cid).await.expect("read");
        let recorded = hostile.recorded_bytes();
        assert!(!recorded.is_empty());
        assert!(recorded.len() <= MAX_RECORDED_BYTES);
    }

    #[tokio::test]
    async fn corrupt_blob_leaves_other_cids_untouched() {
        let inner = MemoryAdapter::new(REPOSITORY).expect("memory");
        let target = b"target blob".to_vec();
        let other = b"other blob".to_vec();
        let target_cid = atproto_dasl::compute_raw_cid(&target).to_string();
        let other_cid = atproto_dasl::compute_raw_cid(&other).to_string();
        inner
            .upload_blob(&target, crate::mime::GENERIC_MIME)
            .await
            .expect("target");
        inner
            .upload_blob(&other, crate::mime::GENERIC_MIME)
            .await
            .expect("other");
        let hostile =
            HostilePdsAdapter::new(inner, HostileMutation::CorruptBlob { cid: target_cid });
        assert_eq!(hostile.get_blob(&other_cid).await.expect("other"), other);
    }

    #[tokio::test]
    async fn recorded_log_caps_to_the_most_recent_entries() {
        let inner = MemoryAdapter::new(REPOSITORY).expect("memory");
        let payload = "x".repeat(4096);
        for seq in 1..=40u64 {
            inner
                .create_record(
                    ENTRY,
                    &format!("{seq:012}"),
                    &json!({"$type": "dev.keytog.entry", "seq": seq, "payload": payload}),
                )
                .await
                .expect("create");
        }
        let hostile = HostilePdsAdapter::new(
            inner,
            HostileMutation::RelocateRkey {
                from: RecordPath::new(ENTRY, "000000000001"),
                to: "000000000099".to_string(),
            },
        );
        hostile
            .get_record(ENTRY, "000000000001")
            .await
            .expect("old read");
        for seq in 2..=40u64 {
            hostile
                .get_record(ENTRY, &format!("{seq:012}"))
                .await
                .expect("new read");
        }
        let recorded = hostile.recorded_bytes();
        assert!(recorded.len() <= MAX_RECORDED_BYTES);
        let text = String::from_utf8(recorded).expect("json text");
        assert!(text.contains("\"seq\":40"));
        assert!(!text.contains("\"seq\":1,"));
    }

    #[tokio::test]
    async fn head_history_caps_to_the_most_recent_entries() {
        let inner = MemoryAdapter::new(REPOSITORY).expect("memory");
        let hostile = HostilePdsAdapter::new(inner, HostileMutation::TruncateHead { seq: 1 });
        let total = u64::try_from(MAX_HEAD_HISTORY).expect("cap") + 5;
        for seq in 1..=total {
            let value = json!({"$type": "dev.keytog.townHead", "entrySeq": seq});
            if seq == 1 {
                hostile
                    .create_record("dev.keytog.townHead", "self", &value)
                    .await
                    .expect("create");
            } else {
                hostile
                    .put_record("dev.keytog.townHead", "self", &value, None)
                    .await
                    .expect("put");
            }
        }
        let head = hostile
            .get_record("dev.keytog.townHead", "self")
            .await
            .expect("get")
            .expect("present");
        // Sequence 1 was evicted, so the wrapper cannot truncate to it.
        assert_eq!(head.value["entrySeq"], json!(total));

        let inner = MemoryAdapter::new(REPOSITORY).expect("memory");
        let hostile =
            HostilePdsAdapter::new(inner, HostileMutation::TruncateHead { seq: total - 1 });
        for seq in 1..=total {
            let value = json!({"$type": "dev.keytog.townHead", "entrySeq": seq});
            if seq == 1 {
                hostile
                    .create_record("dev.keytog.townHead", "self", &value)
                    .await
                    .expect("create");
            } else {
                hostile
                    .put_record("dev.keytog.townHead", "self", &value, None)
                    .await
                    .expect("put");
            }
        }
        let head = hostile
            .get_record("dev.keytog.townHead", "self")
            .await
            .expect("get")
            .expect("present");
        assert_eq!(head.value["entrySeq"], json!(total - 1));
    }

    #[tokio::test]
    async fn delete_middle_entry_filters_list_pages() {
        let inner = MemoryAdapter::new(REPOSITORY).expect("memory");
        for seq in 1..=3 {
            inner
                .create_record(
                    ENTRY,
                    &format!("{seq:012}"),
                    &json!({"$type": "dev.keytog.entry", "seq": seq}),
                )
                .await
                .expect("create");
        }
        let hostile = HostilePdsAdapter::new(inner, HostileMutation::DeleteMiddleEntry { seq: 2 });
        let page = hostile.list_records(ENTRY, None, 10).await.expect("list");
        assert_eq!(page.records.len(), 2);
        assert!(page.records.iter().all(|record| record.value["seq"] != 2));
    }
}
