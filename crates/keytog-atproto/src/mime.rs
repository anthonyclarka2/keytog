//! Blocking upload MIME/reseal gate.
//!
//! A PDS `file-type` sniff can label an encrypted blob with a concrete media
//! type. `tck-frame/v1` ciphertext is uniform random, so the only sound
//! response is to re-seal under a fresh nonce and retry. Records are written
//! only after the store reports `application/octet-stream` with the exact
//! ciphertext size.

use async_trait::async_trait;
use keytog_core::castle::JitterPolicy;
use serde_json::Value;

use crate::castle_session::SessionDelay;
use crate::storage::{BlobRef, RecordRef, StorageAdapter, StorageError};

/// MIME type a sealed ciphertext must be stored under.
pub const GENERIC_MIME: &str = "application/octet-stream";

/// Default number of upload attempts, including the first.
pub const DEFAULT_MIME_ATTEMPTS: usize = 3;

/// Checks a store-reported blob reference against the uploaded bytes.
///
/// # Errors
///
/// Returns [`StorageError::SizeMismatch`] or [`StorageError::CidMismatch`].
pub(crate) fn verify_blob_reference(reference: &BlobRef, bytes: &[u8]) -> Result<(), StorageError> {
    if reference.size != bytes.len() as u64 {
        return Err(StorageError::SizeMismatch);
    }
    if reference.cid != atproto_dasl::compute_raw_cid(bytes).to_string() {
        return Err(StorageError::CidMismatch);
    }
    Ok(())
}

/// Checks fetched bytes against a stored blob reference and an optional exact
/// size.
///
/// # Errors
///
/// Returns [`StorageError::SizeMismatch`] or [`StorageError::CidMismatch`].
pub(crate) fn verify_blob_bytes(
    blob: &BlobRef,
    bytes: &[u8],
    required_size: Option<u64>,
) -> Result<(), StorageError> {
    if required_size.is_some_and(|size| blob.size != size || bytes.len() as u64 != size)
        || blob.size != bytes.len() as u64
    {
        return Err(StorageError::SizeMismatch);
    }
    if blob.cid != atproto_dasl::compute_raw_cid(bytes).to_string() {
        return Err(StorageError::CidMismatch);
    }
    Ok(())
}

/// Uploads sealed bytes, re-sealing when the store reports a non-generic MIME.
///
/// The sealer must draw a fresh nonce on every call. Every attempt uploads with
/// request content type [`GENERIC_MIME`]. A size mismatch is not retried.
///
/// # Errors
///
/// Returns [`StorageError::Config`] when `max_attempts` is zero,
/// [`StorageError::MimeNotGeneric`] when every attempt is labeled with a
/// non-generic type, [`StorageError::SizeMismatch`] when the store reports a
/// size different from the ciphertext, or the sealer/adapter error.
pub async fn store_blob_with_mime_gate<A: StorageAdapter>(
    adapter: &A,
    mut seal: impl FnMut() -> Result<Vec<u8>, StorageError>,
    max_attempts: usize,
) -> Result<BlobRef, StorageError> {
    if max_attempts == 0 {
        return Err(StorageError::Config("max_attempts must be positive"));
    }

    for attempt in 0..max_attempts {
        let bytes = seal()?;
        let reference = adapter.upload_blob(&bytes, GENERIC_MIME).await?;
        verify_blob_reference(&reference, &bytes)?;
        if reference.mime_type == GENERIC_MIME {
            return Ok(reference);
        }
        if attempt + 1 == max_attempts {
            return Err(StorageError::MimeNotGeneric);
        }
    }

    Err(StorageError::MimeNotGeneric)
}

/// Paces every chunk upload inside the fixed-attempt MIME gate.
///
/// The session applies cadence jitter here; non-session callers use
/// [`NoPacing`]. One gate implementation means the fixed-attempt, abort, and
/// empty-object rules cannot drift between callers.
#[async_trait]
pub trait UploadPacer: Send + Sync {
    /// Runs before one chunk upload request.
    ///
    /// # Errors
    ///
    /// Returns a pacing error, which aborts the gate.
    async fn before_chunk(&self) -> Result<(), StorageError>;
}

/// A pacer that does nothing.
pub struct NoPacing;

#[async_trait]
impl UploadPacer for NoPacing {
    async fn before_chunk(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

/// Applies a Keep/Castle jitter policy through a [`SessionDelay`] seam.
pub struct JitterPacing<'a> {
    /// Delay seam.
    pub delay: &'a dyn SessionDelay,
    /// Jitter policy.
    pub jitter: &'a JitterPolicy,
}

#[async_trait]
impl UploadPacer for JitterPacing<'_> {
    async fn before_chunk(&self) -> Result<(), StorageError> {
        self.delay
            .delay(self.jitter.sample().map_err(StorageError::Castle)?)
            .await;
        Ok(())
    }
}

/// Seals one whole object, uploads every chunk on every fixed attempt, and
/// returns the first complete all-generic attempt.
///
/// The sealer must return all chunks and draw fresh nonces on every call. Every
/// configured attempt runs even after an all-generic attempt succeeds, so a PDS
/// cannot change the request count by returning a non-generic MIME early.
/// Size or CID mismatches abort without a retry. Unused attempt blobs remain
/// unreferenced by the caller.
///
/// # Errors
///
/// Returns [`StorageError::Config`] when `max_attempts` is zero,
/// [`StorageError::InvalidRecord`] for an empty object,
/// [`StorageError::MimeNotGeneric`] when every attempt is labeled with a
/// non-generic type, [`StorageError::SizeMismatch`] or
/// [`StorageError::CidMismatch`] for a bad store response, or the
/// sealer/adapter error.
pub async fn store_object_with_fixed_mime_attempts<A, S>(
    adapter: &A,
    seal: S,
    max_attempts: usize,
) -> Result<Vec<BlobRef>, StorageError>
where
    A: StorageAdapter,
    S: FnMut() -> Result<Vec<Vec<u8>>, StorageError>,
{
    store_object_with_fixed_mime_attempts_paced(adapter, seal, max_attempts, &NoPacing)
        .await
        .map(|(references, _)| references)
}

/// Seals one whole object through the gate and reports the observed uploads.
///
/// Returns the accepted references and the exact number of `upload_blob`
/// requests issued, so a caller can compare its accounting against the adapter.
///
/// # Errors
///
/// Returns the same errors as [`store_object_with_fixed_mime_attempts`], plus
/// a pacer error.
pub async fn store_object_with_fixed_mime_attempts_paced<A, S, P>(
    adapter: &A,
    mut seal: S,
    max_attempts: usize,
    pacer: &P,
) -> Result<(Vec<BlobRef>, usize), StorageError>
where
    A: StorageAdapter,
    S: FnMut() -> Result<Vec<Vec<u8>>, StorageError>,
    P: UploadPacer + ?Sized,
{
    if max_attempts == 0 {
        return Err(StorageError::Config("max_attempts must be positive"));
    }

    let mut accepted = None;
    let mut observed = 0usize;
    for _ in 0..max_attempts {
        let chunks = seal()?;
        if chunks.is_empty() {
            return Err(StorageError::InvalidRecord);
        }
        let mut references = Vec::with_capacity(chunks.len());
        let mut all_generic = true;
        for chunk in &chunks {
            pacer.before_chunk().await?;
            let reference = adapter.upload_blob(chunk, GENERIC_MIME).await?;
            observed += 1;
            verify_blob_reference(&reference, chunk)?;
            if reference.mime_type != GENERIC_MIME {
                all_generic = false;
            }
            references.push(reference);
        }
        if all_generic && accepted.is_none() {
            accepted = Some(references);
        }
    }
    accepted
        .map(|references| (references, observed))
        .ok_or(StorageError::MimeNotGeneric)
}

/// Seals an object through the fixed-attempt gate, then creates a record using
/// the accepted blob references.
///
/// No record is written when the gate fails.
///
/// # Errors
///
/// Returns the same errors as [`store_object_with_fixed_mime_attempts`], plus
/// any error from the builder or [`StorageAdapter::create_record`].
pub async fn create_record_with_fixed_mime_attempts<A, S, B>(
    adapter: &A,
    collection: &str,
    rkey: &str,
    seal: S,
    mut build: B,
    max_attempts: usize,
) -> Result<RecordRef, StorageError>
where
    A: StorageAdapter,
    S: FnMut() -> Result<Vec<Vec<u8>>, StorageError>,
    B: FnMut(&[BlobRef]) -> Result<Value, StorageError>,
{
    let references = store_object_with_fixed_mime_attempts(adapter, seal, max_attempts).await?;
    let value = build(&references)?;
    adapter.create_record(collection, rkey, &value).await
}

/// Seals, uploads through the MIME gate, then creates a record using the
/// returned blob reference.
///
/// The builder receives the store-reported [`BlobRef`]; callers must not supply
/// MIME type or size independently. No record is written when the gate fails.
///
/// # Errors
///
/// Returns the same errors as [`store_blob_with_mime_gate`], plus any error
/// from the builder or [`StorageAdapter::create_record`].
pub async fn create_record_with_sealed_blob<A, S, B>(
    adapter: &A,
    collection: &str,
    rkey: &str,
    seal: S,
    mut build: B,
    max_attempts: usize,
) -> Result<RecordRef, StorageError>
where
    A: StorageAdapter,
    S: FnMut() -> Result<Vec<u8>, StorageError>,
    B: FnMut(&BlobRef) -> Result<Value, StorageError>,
{
    let reference = store_blob_with_mime_gate(adapter, seal, max_attempts).await?;
    let value = build(&reference)?;
    adapter.create_record(collection, rkey, &value).await
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use serde_json::json;

    use super::*;
    use crate::storage::{MemoryAdapter, RecordPage, RecordWrite, StorageAdapter, StoredRecord};

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
    const COLLECTION: &str = "dev.keytog.entry";

    struct FakeAdapter {
        memory: MemoryAdapter,
        responses: Mutex<std::collections::VecDeque<String>>,
        uploads: Mutex<Vec<(Vec<u8>, String)>>,
    }

    impl FakeAdapter {
        fn new(responses: &[&str]) -> Self {
            Self {
                memory: MemoryAdapter::new(REPOSITORY).expect("memory"),
                responses: Mutex::new(responses.iter().map(|value| (*value).to_string()).collect()),
                uploads: Mutex::new(Vec::new()),
            }
        }

        fn upload_count(&self) -> usize {
            self.uploads
                .lock()
                .map(|uploads| uploads.len())
                .unwrap_or(0)
        }

        fn uploads(&self) -> Vec<(Vec<u8>, String)> {
            self.uploads
                .lock()
                .map(|uploads| uploads.clone())
                .unwrap_or_default()
        }
    }

    #[async_trait]
    impl StorageAdapter for FakeAdapter {
        async fn get_record(
            &self,
            collection: &str,
            rkey: &str,
        ) -> Result<Option<StoredRecord>, StorageError> {
            self.memory.get_record(collection, rkey).await
        }

        async fn list_records(
            &self,
            collection: &str,
            cursor: Option<&str>,
            limit: u8,
        ) -> Result<RecordPage, StorageError> {
            self.memory.list_records(collection, cursor, limit).await
        }

        async fn create_record(
            &self,
            collection: &str,
            rkey: &str,
            value: &Value,
        ) -> Result<RecordRef, StorageError> {
            self.memory.create_record(collection, rkey, value).await
        }

        async fn put_record(
            &self,
            collection: &str,
            rkey: &str,
            value: &Value,
            swap_cid: Option<&str>,
        ) -> Result<RecordRef, StorageError> {
            self.memory
                .put_record(collection, rkey, value, swap_cid)
                .await
        }

        async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
            self.memory.delete_record(collection, rkey).await
        }

        async fn upload_blob(
            &self,
            bytes: &[u8],
            content_type: &str,
        ) -> Result<BlobRef, StorageError> {
            self.uploads
                .lock()
                .map_err(|_| StorageError::Config("test lock poisoned"))?
                .push((bytes.to_vec(), content_type.to_string()));
            let mime_type = self
                .responses
                .lock()
                .map_err(|_| StorageError::Config("test lock poisoned"))?
                .pop_front()
                .unwrap_or_else(|| GENERIC_MIME.to_string());
            Ok(BlobRef {
                cid: atproto_dasl::compute_raw_cid(bytes).to_string(),
                mime_type,
                size: bytes.len() as u64,
            })
        }

        async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
            self.memory.get_blob(cid).await
        }

        async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
            self.memory.apply_writes(writes).await
        }
    }

    fn sealer() -> impl FnMut() -> Result<Vec<u8>, StorageError> {
        let mut nonce = 0u8;
        move || {
            nonce = nonce.wrapping_add(1);
            let mut bytes = vec![nonce; 24];
            bytes.extend_from_slice(b"ciphertext");
            Ok(bytes)
        }
    }

    #[tokio::test]
    async fn one_non_generic_response_causes_exactly_one_reseal() {
        let adapter = FakeAdapter::new(&["video/mp2t", GENERIC_MIME]);
        let reference = store_blob_with_mime_gate(&adapter, sealer(), 3)
            .await
            .expect("gate");
        assert_eq!(reference.mime_type, GENERIC_MIME);
        assert_eq!(adapter.upload_count(), 2);
        let uploads = adapter.uploads();
        assert!(
            uploads
                .iter()
                .all(|(_, content_type)| content_type == GENERIC_MIME)
        );
        assert_ne!(uploads[0].0[..24], uploads[1].0[..24]);
    }

    #[tokio::test]
    async fn persistent_non_generic_mime_stops_at_the_cap() {
        let adapter = FakeAdapter::new(&["video/mp2t", "video/mp2t", "video/mp2t"]);
        assert!(matches!(
            store_blob_with_mime_gate(&adapter, sealer(), 3).await,
            Err(StorageError::MimeNotGeneric)
        ));
        assert_eq!(adapter.upload_count(), 3);
    }

    #[tokio::test]
    async fn mime_parameters_are_not_generic() {
        let adapter = FakeAdapter::new(&["video/mp2t; charset=binary", GENERIC_MIME]);
        let reference = store_blob_with_mime_gate(&adapter, sealer(), 3)
            .await
            .expect("gate");
        assert_eq!(reference.mime_type, GENERIC_MIME);
        assert_eq!(adapter.upload_count(), 2);
    }

    #[tokio::test]
    async fn zero_attempts_is_rejected_before_upload() {
        let adapter = FakeAdapter::new(&[]);
        assert!(matches!(
            store_blob_with_mime_gate(&adapter, sealer(), 0).await,
            Err(StorageError::Config(_))
        ));
        assert_eq!(adapter.upload_count(), 0);
    }

    #[tokio::test]
    async fn one_attempt_performs_exactly_one_upload() {
        let adapter = FakeAdapter::new(&[GENERIC_MIME]);
        store_blob_with_mime_gate(&adapter, sealer(), 1)
            .await
            .expect("gate");
        assert_eq!(adapter.upload_count(), 1);
    }

    enum Corrupt {
        Size,
        Cid,
    }

    struct Mislabelled(FakeAdapter, Corrupt);

    #[async_trait]
    impl StorageAdapter for Mislabelled {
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
            value: &Value,
        ) -> Result<RecordRef, StorageError> {
            self.0.create_record(collection, rkey, value).await
        }

        async fn put_record(
            &self,
            collection: &str,
            rkey: &str,
            value: &Value,
            swap_cid: Option<&str>,
        ) -> Result<RecordRef, StorageError> {
            self.0.put_record(collection, rkey, value, swap_cid).await
        }

        async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
            self.0.delete_record(collection, rkey).await
        }

        async fn upload_blob(
            &self,
            bytes: &[u8],
            content_type: &str,
        ) -> Result<BlobRef, StorageError> {
            let mut reference = self.0.upload_blob(bytes, content_type).await?;
            match self.1 {
                Corrupt::Size => reference.size += 1,
                Corrupt::Cid => {
                    reference.cid =
                        "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku".to_string();
                }
            }
            Ok(reference)
        }

        async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
            self.0.get_blob(cid).await
        }

        async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
            self.0.apply_writes(writes).await
        }
    }

    #[tokio::test]
    async fn size_mismatch_is_not_retried() {
        let adapter = Mislabelled(FakeAdapter::new(&[GENERIC_MIME]), Corrupt::Size);
        assert!(matches!(
            store_blob_with_mime_gate(&adapter, sealer(), 3).await,
            Err(StorageError::SizeMismatch)
        ));
        assert_eq!(adapter.0.upload_count(), 1);
    }

    fn object_sealer() -> impl FnMut() -> Result<Vec<Vec<u8>>, StorageError> {
        let mut attempt = 0u8;
        move || {
            attempt = attempt.wrapping_add(1);
            Ok(vec![vec![attempt; 24], vec![attempt.wrapping_add(1); 24]])
        }
    }

    struct CountingPacer(std::sync::atomic::AtomicUsize);

    #[async_trait]
    impl UploadPacer for CountingPacer {
        async fn before_chunk(&self) -> Result<(), StorageError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    #[derive(Default)]
    struct RecordingDelay(Mutex<Vec<u64>>);

    impl RecordingDelay {
        fn delays(&self) -> Vec<u64> {
            self.0
                .lock()
                .map(|delays| delays.clone())
                .unwrap_or_default()
        }
    }

    #[async_trait]
    impl SessionDelay for RecordingDelay {
        async fn delay(&self, milliseconds: u64) {
            if let Ok(mut delays) = self.0.lock() {
                delays.push(milliseconds);
            }
        }
    }

    #[tokio::test]
    async fn object_gate_reports_observed_uploads_and_paces_every_chunk() {
        let adapter = FakeAdapter::new(&[GENERIC_MIME; 6]);
        let pacer = CountingPacer(std::sync::atomic::AtomicUsize::new(0));
        let (references, observed) =
            store_object_with_fixed_mime_attempts_paced(&adapter, object_sealer(), 3, &pacer)
                .await
                .expect("gate");
        assert_eq!(references.len(), 2);
        assert_eq!(observed, 6);
        assert_eq!(adapter.upload_count(), 6);
        assert_eq!(pacer.0.load(std::sync::atomic::Ordering::SeqCst), 6);
    }

    #[tokio::test]
    async fn jitter_pacing_delays_every_chunk_upload_once() {
        let adapter = FakeAdapter::new(&[GENERIC_MIME; 4]);
        let delay = RecordingDelay::default();
        let jitter = JitterPolicy::new(7, 7).expect("jitter");
        let pacer = JitterPacing {
            delay: &delay,
            jitter: &jitter,
        };
        let (_, observed) =
            store_object_with_fixed_mime_attempts_paced(&adapter, object_sealer(), 2, &pacer)
                .await
                .expect("gate");
        assert_eq!(observed, 4);
        assert_eq!(adapter.upload_count(), 4);
        assert_eq!(delay.delays(), vec![7, 7, 7, 7]);
    }

    #[tokio::test]
    async fn object_gate_rejects_an_empty_object_before_uploading() {
        let adapter = FakeAdapter::new(&[]);
        assert!(matches!(
            store_object_with_fixed_mime_attempts(&adapter, || Ok(Vec::new()), 3).await,
            Err(StorageError::InvalidRecord)
        ));
        assert_eq!(adapter.upload_count(), 0);
    }

    #[tokio::test]
    async fn object_gate_uploads_every_fixed_attempt() {
        let adapter = FakeAdapter::new(&[
            GENERIC_MIME,
            GENERIC_MIME,
            GENERIC_MIME,
            GENERIC_MIME,
            GENERIC_MIME,
            GENERIC_MIME,
        ]);
        let references = store_object_with_fixed_mime_attempts(&adapter, object_sealer(), 3)
            .await
            .expect("gate");
        assert_eq!(references.len(), 2);
        assert_eq!(adapter.upload_count(), 6);
        let uploads = adapter.uploads();
        assert!(
            uploads
                .iter()
                .all(|(_, content_type)| content_type == GENERIC_MIME)
        );
        assert_ne!(uploads[0].0[..24], uploads[2].0[..24]);
        assert_ne!(uploads[2].0[..24], uploads[4].0[..24]);
    }

    #[tokio::test]
    async fn object_gate_selects_the_first_all_generic_attempt() {
        let adapter = FakeAdapter::new(&["video/mp2t", "video/mp2t", GENERIC_MIME, GENERIC_MIME]);
        let references = store_object_with_fixed_mime_attempts(&adapter, object_sealer(), 2)
            .await
            .expect("gate");
        assert_eq!(adapter.upload_count(), 4);
        let uploads = adapter.uploads();
        assert_eq!(
            references[0].cid,
            atproto_dasl::compute_raw_cid(&uploads[2].0).to_string()
        );
        assert_eq!(
            references[1].cid,
            atproto_dasl::compute_raw_cid(&uploads[3].0).to_string()
        );
    }

    #[tokio::test]
    async fn object_gate_cid_mismatch_is_not_retried() {
        let adapter = Mislabelled(FakeAdapter::new(&[GENERIC_MIME]), Corrupt::Cid);
        assert!(matches!(
            store_object_with_fixed_mime_attempts(&adapter, object_sealer(), 3).await,
            Err(StorageError::CidMismatch)
        ));
        assert_eq!(adapter.0.upload_count(), 1);
    }

    #[tokio::test]
    async fn object_gate_rejects_zero_attempts_and_empty_objects() {
        let adapter = FakeAdapter::new(&[]);
        assert!(matches!(
            store_object_with_fixed_mime_attempts(&adapter, object_sealer(), 0).await,
            Err(StorageError::Config(_))
        ));
        assert_eq!(adapter.upload_count(), 0);
        assert!(matches!(
            store_object_with_fixed_mime_attempts(&adapter, || Ok(Vec::new()), 1).await,
            Err(StorageError::InvalidRecord)
        ));
    }

    #[tokio::test]
    async fn object_gate_failure_writes_no_record() {
        let adapter = FakeAdapter::new(&["video/mp2t", "video/mp2t", "video/mp2t", "video/mp2t"]);
        let result = create_record_with_fixed_mime_attempts(
            &adapter,
            COLLECTION,
            "000000000001",
            object_sealer(),
            |blobs| {
                Ok(json!({
                    "$type": "dev.keytog.citem",
                    "blobs": blobs.iter().map(BlobRef::to_value).collect::<Vec<_>>(),
                }))
            },
            2,
        )
        .await;
        assert!(matches!(result, Err(StorageError::MimeNotGeneric)));
        assert_eq!(adapter.upload_count(), 4);
        assert!(
            adapter
                .get_record(COLLECTION, "000000000001")
                .await
                .expect("get")
                .is_none()
        );
    }

    #[tokio::test]
    async fn record_writer_uses_the_gate_result() {
        let adapter = FakeAdapter::new(&["video/mp2t", GENERIC_MIME]);
        let record = create_record_with_sealed_blob(
            &adapter,
            COLLECTION,
            "000000000001",
            sealer(),
            |blob| {
                Ok(json!({
                    "$type": "dev.keytog.entry",
                    "seq": 1,
                    "blob": blob.to_value(),
                }))
            },
            3,
        )
        .await
        .expect("record");
        let stored = adapter
            .get_record(COLLECTION, "000000000001")
            .await
            .expect("get")
            .expect("present");
        assert_eq!(stored.value["blob"]["mimeType"], GENERIC_MIME);
        assert_eq!(stored.value["blob"]["size"], 34);
        assert_eq!(stored.cid, record.cid);
    }

    #[tokio::test]
    async fn failed_gate_writes_no_record() {
        let adapter = FakeAdapter::new(&["video/mp2t"]);
        let result = create_record_with_sealed_blob(
            &adapter,
            COLLECTION,
            "000000000001",
            sealer(),
            |_| Ok(json!({"$type": "dev.keytog.entry", "seq": 1})),
            1,
        )
        .await;
        assert!(matches!(result, Err(StorageError::MimeNotGeneric)));
        assert!(
            adapter
                .get_record(COLLECTION, "000000000001")
                .await
                .expect("get")
                .is_none()
        );
    }
}
