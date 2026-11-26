//! SPEC §17.2 truth-table rows whose Town leg must run through a real
//! adapter: rows 1, 2, 6, and 8. `keytog-core` cannot dev-depend on
//! `keytog-atproto` (a dependency cycle), so these rows live here and drive a
//! real Town fixture plus a real Keep fixture through [`MemoryAdapter`].
//! Rows 3–5 stay in `keytog-core/tests/keep_gates.rs`. Row 7 (offline replica)
//! is an explicit gate in
//! `keytog-atproto/tests/chaos.rs::row7_pds_offline_local_replica_decrypts_keep`;
//! `tests/keep_repo.rs` also has an offline round-trip regression.

use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use keytog_atproto::{
    AnchorPublisher, FileKeepHeadStore, FileKeepIndexStore, KeepKeySource, KeepLoadLimits,
    KeepRepository, LiveKeepObjects, MemoryAdapter, StorageAdapter, StorageError, TownRepository,
};
use keytog_core::castle::{
    CASTLE_BLOB_MIME, CastleDevice, CastleHead, CastleId, CastleMember, Citem, DeviceSigningKey,
    DeviceWrapKey, Puk,
};
use keytog_core::container::{ObjectContext, ObjectId, VaultId, ZoneId, seal_object};
use keytog_core::keep::{
    KeepDevice, KeepError, KeepGenesis, KeepId, KeepIndex, KeepIndexEntry, KeepIndexPayloadV1,
    KeepPayloadHeader, Kenvelope, Kitem, VerifiedKeepHead, recover_latest_epoch,
};
use keytog_core::keys::{EpochKey, ObjectDek, RootSeed, XWingPrivateKey};
use keytog_core::shamir::{self, Share};
use keytog_core::town::{
    ENTRY_TYPE, PublisherDelegation, PublisherSigningKey, TakSigningKey, TownAnchor, TownHead,
    TownManifest, TownTrustPin, TownWriter,
};
use keytog_core::wire::BlobRef;
use serde_json::{Value, json};

const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const NOW: u64 = 1_800_000_000;
static COUNTER: AtomicU64 = AtomicU64::new(0);
const PLAINTEXT: &[u8] = b"top secret keep";

fn vault_id() -> VaultId {
    VaultId::new([0x11; 16])
}

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "keytog-gates-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        )))
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An in-memory Town anchor log, as the Town tests use it.
#[derive(Default)]
struct MemoryAnchors {
    anchors: Mutex<Vec<TownAnchor>>,
}

#[async_trait]
impl AnchorPublisher for MemoryAnchors {
    async fn append(&self, anchor: &TownAnchor) -> Result<(), StorageError> {
        let mut anchors = self
            .anchors
            .lock()
            .map_err(|_| StorageError::Config("anchor lock poisoned"))?;
        if let Some(previous) = anchors
            .iter()
            .rev()
            .find(|previous| previous.vault_id() == anchor.vault_id())
        {
            anchor.check_monotonic(previous)?;
        }
        anchors.push(anchor.clone());
        Ok(())
    }

    async fn latest(&self, vault_id: &str) -> Result<Option<TownAnchor>, StorageError> {
        Ok(self
            .anchors
            .lock()
            .map_err(|_| StorageError::Config("anchor lock poisoned"))?
            .iter()
            .rev()
            .find(|anchor| anchor.vault_id() == vault_id)
            .cloned())
    }
}

/// Initializes a signed Town and appends one public entry to the adapter.
async fn publish_town(adapter: &MemoryAdapter, text: &str) {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("tak");
    let publisher = PublisherSigningKey::from_seed(&[2u8; 32]).expect("publisher");
    let pin = TownTrustPin::new(REPOSITORY, vault_id(), &tak.did_key()).expect("pin");
    let delegation = PublisherDelegation::new(
        vault_id(),
        REPOSITORY,
        &publisher.public_key(),
        0,
        NOW + 10_000,
        &tak,
    )
    .expect("delegation");
    let manifest = TownManifest::new(&pin, 1, NOW, &tak, vec![delegation]).expect("manifest");
    let genesis = TownHead::genesis(&manifest, &pin, NOW, &tak).expect("genesis");
    TownRepository::initialize(adapter, &pin, &manifest, &genesis)
        .await
        .expect("town initialize");
    let mut writer = TownWriter::with_publisher(manifest, pin.clone(), &publisher).expect("writer");
    let (entry, head) = writer
        .append(
            &genesis,
            json!({"$type": "dev.keytog.test.note", "text": text}),
            NOW + 1,
        )
        .expect("town append");
    TownRepository::append(adapter, &pin, &entry, &head)
        .await
        .expect("town repository append");
}

fn town_limits() -> keytog_atproto::TownLoadLimits {
    keytog_atproto::TownLoadLimits::new(100, 100, 1_000_000, 32, 10_000).expect("limits")
}

/// A Keep vault whose records are served from the same adapter as the Town.
struct Keep {
    pin: keytog_core::keep::KeepTrustPin,
    head: keytog_core::keep::KeepHead,
    epoch_key: EpochKey,
    principal: DeviceSigningKey,
    device_envelope: Kenvelope,
    recovery_envelope: Kenvelope,
    shares: Vec<Share>,
    item: Kitem,
    item_dek: ObjectDek,
    index_dek: ObjectDek,
    plaintext: Vec<u8>,
    _dir: TestDir,
    head_store: FileKeepHeadStore,
    index_store: FileKeepIndexStore,
}

impl Keep {
    /// Genesis, one item, and its committed index, all on `adapter`.
    async fn create(adapter: &MemoryAdapter) -> Self {
        let principal = DeviceSigningKey::from_seed(&[3u8; 32]).expect("principal");
        let plan = KeepGenesis::generate(
            REPOSITORY,
            vault_id(),
            &principal,
            vec![KeepDevice::new(
                KeepId::from_bytes([3u8; 16]),
                &principal.public_key(),
                &DeviceWrapKey::from_seed(&[103u8; 32]).public_key(),
                1,
            )],
        )
        .expect("genesis");
        let pin = plan.pin().clone();
        let head = plan.head().clone();
        let epoch_key =
            EpochKey::from_bytes(plan.epoch_key().epoch(), *plan.epoch_key().expose_secret());
        let verified = head.verified(&pin).expect("verified");
        let item_dek = ObjectDek::from_bytes([7u8; 32]);
        let index_dek = ObjectDek::from_bytes([9u8; 32]);
        let header = KeepPayloadHeader::from_unix(NOW, "note").expect("header");
        let plaintext = header.encode_with_content(PLAINTEXT).expect("plaintext");
        let blob = upload_plaintext(
            adapter,
            &plaintext,
            &item_dek,
            &ObjectContext {
                vault_id: vault_id(),
                zone_id: ZoneId::Keep,
                epoch: 1,
                object_id: ObjectId::new([0x77; 16]),
            },
        )
        .await;
        let item = Kitem::seal(
            &pin,
            &verified,
            &principal,
            KeepId::from_bytes([0x77; 16]),
            &epoch_key,
            &item_dek,
            vec![blob],
        )
        .expect("item");
        let index = build_index(
            adapter,
            &pin,
            &verified,
            1,
            &epoch_key,
            &index_dek,
            &principal,
            vec![KeepIndexEntry::new(item.object_id(), item.rkey())],
        )
        .await;
        let dir = TestDir::new();
        let head_store = FileKeepHeadStore::open(&dir.0.join("heads.jsonl"), &pin)
            .await
            .expect("head store");
        let index_store = FileKeepIndexStore::open(&dir.0.join("index.jsonl"), &pin)
            .await
            .expect("index store");
        let mut envelopes = plan.device_envelopes().to_vec();
        envelopes.push(plan.recovery_envelope().clone());
        KeepRepository::initialize(
            adapter,
            &pin,
            &head_store,
            &index_store,
            &head,
            &envelopes,
            &index,
        )
        .await
        .expect("keep initialize");
        let state = KeepRepository::load_state(
            adapter,
            &pin,
            &head_store,
            &index_store,
            &KeepLoadLimits::default(),
        )
        .await
        .expect("keep load");
        let checked = state.require_checked().expect("checked");
        // The genesis index already names this item, so appending it is the
        // only commit left before it can be read back.
        KeepRepository::append_item(adapter, &pin, &checked, &item, &LiveKeepObjects::default())
            .await
            .expect("append item");
        Self {
            pin,
            head,
            epoch_key,
            principal,
            device_envelope: plan.device_envelopes()[0].clone(),
            recovery_envelope: plan.recovery_envelope().clone(),
            shares: plan.shares().to_vec(),
            item,
            item_dek,
            index_dek,
            plaintext,
            _dir: dir,
            head_store,
            index_store,
        }
    }

    fn verified(&self) -> VerifiedKeepHead<'_> {
        self.head.verified(&self.pin).expect("verified head")
    }

    fn open_item(&self, key: &EpochKey) -> Result<ObjectDek, KeepError> {
        self.item.open_verified(&self.pin, &self.verified(), key)
    }
}

async fn upload_plaintext(
    adapter: &MemoryAdapter,
    plaintext: &[u8],
    dek: &ObjectDek,
    context: &ObjectContext,
) -> BlobRef {
    let sealed = seal_object(plaintext, dek, context).expect("seal");
    assert_eq!(sealed.chunks().len(), 1);
    adapter
        .upload_blob(&sealed.chunks()[0], keytog_atproto::GENERIC_MIME)
        .await
        .expect("upload")
}

#[allow(clippy::too_many_arguments)]
async fn build_index(
    adapter: &MemoryAdapter,
    pin: &keytog_core::keep::KeepTrustPin,
    head: &VerifiedKeepHead<'_>,
    seq: u64,
    epoch_key: &EpochKey,
    dek: &ObjectDek,
    signer: &DeviceSigningKey,
    entries: Vec<KeepIndexEntry>,
) -> KeepIndex {
    let plaintext = KeepIndexPayloadV1::encode(entries).expect("encode");
    let context = ObjectContext {
        vault_id: vault_id(),
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: KeepIndex::object_id(seq),
    };
    let blob = upload_plaintext(adapter, &plaintext, dek, &context).await;
    KeepIndex::seal(pin, head, signer, seq, epoch_key, dek, vec![blob]).expect("index")
}

/// Every stored Keep record value, exactly as a stranger reading the PDS sees
/// it.
async fn kept_record_values(adapter: &MemoryAdapter) -> Vec<Value> {
    let mut values = Vec::new();
    for collection in [
        keytog_core::keep::KEEP_HEAD_TYPE,
        keytog_core::keep::KENVELOPE_TYPE,
        keytog_core::keep::KITEM_TYPE,
        keytog_core::keep::KEEP_INDEX_TYPE,
        keytog_core::keep::KEEP_EPOCH_LINK_TYPE,
    ] {
        let page = adapter
            .list_records(collection, None, 100)
            .await
            .expect("list");
        values.extend(page.records.into_iter().map(|record| record.value));
    }
    assert!(values.len() >= 5, "expected a head, envelopes, item, index");
    values
}

/// Reads every payload-bearing Town entry the adapter serves.
async fn town_entry_texts(adapter: &MemoryAdapter) -> Vec<String> {
    let page = adapter
        .list_records(ENTRY_TYPE, None, 100)
        .await
        .expect("entries");
    page.records
        .into_iter()
        .map(|record| {
            record.value["payload"]["text"]
                .as_str()
                .expect("entry text")
                .to_string()
        })
        .collect()
}

/// Asserts that no serialized spelling of any secret appears in `record`.
///
/// Secrets in the wire shape are base64 `$bytes` fields, not hex text, so this
/// decodes every `$bytes` value and checks the raw bytes, and also keeps the
/// hex needle check for accidental plaintext or debug output.
fn assert_record_hides(record: &Value, secrets: &[&[u8]]) {
    let text = serde_json::to_string(record).expect("json");
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        assert!(
            !text.contains(&hex::encode(secret)),
            "record leaks a {}-byte secret as hex text",
            secret.len()
        );
        if let Ok(utf8) = std::str::from_utf8(secret)
            && !utf8.is_empty()
        {
            assert!(
                !text.contains(utf8),
                "record leaks secret text of length {}",
                utf8.len()
            );
        }
    }
    let mut decoded = Vec::new();
    collect_bytes(record, &mut decoded);
    for (index, bytes) in decoded.iter().enumerate() {
        for secret in secrets {
            assert!(
                !contains(bytes, secret),
                "$bytes field {index} contains a {}-byte secret",
                secret.len()
            );
        }
    }
}

/// Collects every decoded `$bytes` value reachable from `value`.
fn collect_bytes(value: &Value, out: &mut Vec<Vec<u8>>) {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(encoded)) = map.get("$bytes")
                && let Ok(bytes) = data_encoding::BASE64.decode(encoded.as_bytes())
            {
                out.push(bytes);
            }
            for nested in map.values() {
                collect_bytes(nested, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_bytes(item, out);
            }
        }
        _ => {}
    }
}

/// Returns whether `needle` appears as a contiguous slice of `haystack`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// All the secrets a leak would have to spell, in any wire encoding.
fn keep_secrets(keep: &Keep) -> Vec<&[u8]> {
    vec![
        keep.epoch_key.expose_secret().as_slice(),
        keep.item_dek.expose_secret().as_slice(),
        keep.index_dek.expose_secret().as_slice(),
        keep.plaintext.as_slice(),
    ]
}

#[tokio::test]
async fn row1_anonymous_scraper_reads_town_only() {
    let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
    publish_town(&adapter, "public").await;
    let keep = Keep::create(&adapter).await;

    // Anyone can download the public Town payload from the adapter itself.
    assert_eq!(town_entry_texts(&adapter).await, vec!["public".to_string()]);
    // A scraper with the complete Keep record set learns no plaintext, key, or
    // DEK bytes, however they would be spelled on the wire.
    for value in kept_record_values(&adapter).await {
        assert_record_hides(&value, &keep_secrets(&keep));
    }
    // Without an epoch key the item cannot be opened.
    assert!(matches!(
        keep.open_item(&EpochKey::from_bytes(1, [0x55; 32])),
        Err(KeepError::Authentication)
    ));
}

#[tokio::test]
async fn row2_honest_pds_operator_reads_town_only() {
    let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
    publish_town(&adapter, "public").await;
    let keep = Keep::create(&adapter).await;

    // The honest operator's own Town read path verifies and loads the entries.
    let summary = TownRepository::load(
        &adapter,
        &MemoryAnchors::default(),
        &TownTrustPin::new(
            REPOSITORY,
            vault_id(),
            &TakSigningKey::from_seed(&[1u8; 32]).expect("tak").did_key(),
        )
        .expect("town pin"),
        &town_limits(),
    )
    .await
    .expect("town load");
    assert_eq!(summary.entry_seq, 1);
    assert_eq!(town_entry_texts(&adapter).await, vec!["public".to_string()]);

    // The Keep records verify honestly, yet even the operator has no keys:
    // they still disclose nothing and decrypt nothing.
    KeepRepository::load_state(
        &adapter,
        &keep.pin,
        &keep.head_store,
        &keep.index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("keep load");
    for value in kept_record_values(&adapter).await {
        assert_record_hides(&value, &keep_secrets(&keep));
    }
    assert!(matches!(
        keep.open_item(&EpochKey::from_bytes(1, [0x55; 32])),
        Err(KeepError::Authentication)
    ));
}

#[tokio::test]
async fn row6_principal_on_an_enrolled_device_reads_and_writes_all_three() {
    let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
    publish_town(&adapter, "public").await;
    let keep = Keep::create(&adapter).await;
    let castle = castle_bundle();

    // Town: a real public record through the adapter.
    assert_eq!(town_entry_texts(&adapter).await, vec!["public".to_string()]);

    // Castle: the member opens its epoch and item.
    let castle_head = castle.head.verified(&castle.pin).expect("castle head");
    let castle_key = castle
        .envelope
        .open_verified(&castle.pin, &castle_head, &castle.puk)
        .expect("castle epoch");
    castle
        .item
        .open_verified(&castle.pin, &castle_head, &castle_key)
        .expect("castle item");

    // Keep: the principal device reads the object back through the adapter.
    let state = KeepRepository::load_state(
        &adapter,
        &keep.pin,
        &keep.head_store,
        &keep.index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("keep load");
    let checked = state.require_checked().expect("checked");
    let object = KeepRepository::load_object(
        &adapter,
        &keep.pin,
        &state,
        &keep.item.rkey().to_text(),
        &KeepKeySource {
            epoch_key: &keep.epoch_key,
        },
        &KeepLoadLimits::default(),
    )
    .await
    .expect("load object");
    assert_eq!(object.content(), PLAINTEXT);
    let entries = KeepRepository::list_objects(
        &adapter,
        &keep.pin,
        &state,
        &KeepKeySource {
            epoch_key: &keep.epoch_key,
        },
        &KeepLoadLimits::default(),
    )
    .await
    .expect("list objects");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].object_id(), keep.item.object_id());
    keep.device_envelope
        .open_device_verified(
            &keep.pin,
            &keep.verified(),
            &DeviceWrapKey::from_seed(&[103u8; 32]),
        )
        .expect("device envelope");

    // And the principal can write: a second object and its index commit.
    let new_dek = ObjectDek::from_bytes([0x41; 32]);
    let new_plaintext = KeepPayloadHeader::from_unix(NOW, "note")
        .expect("header")
        .encode_with_content(b"second secret")
        .expect("plaintext");
    let new_item = {
        let blob = upload_plaintext(
            &adapter,
            &new_plaintext,
            &new_dek,
            &ObjectContext {
                vault_id: vault_id(),
                zone_id: ZoneId::Keep,
                epoch: 1,
                object_id: ObjectId::new([0x79; 16]),
            },
        )
        .await;
        Kitem::seal(
            &keep.pin,
            &keep.verified(),
            &keep.principal,
            KeepId::from_bytes([0x79; 16]),
            &keep.epoch_key,
            &new_dek,
            vec![blob],
        )
        .expect("second item")
    };
    KeepRepository::append_item(
        &adapter,
        &keep.pin,
        &checked,
        &new_item,
        &LiveKeepObjects::default(),
    )
    .await
    .expect("append second");
    let new_index = build_index(
        &adapter,
        &keep.pin,
        &keep.verified(),
        2,
        &keep.epoch_key,
        &ObjectDek::from_bytes([0x42; 32]),
        &keep.principal,
        vec![
            KeepIndexEntry::new(keep.item.object_id(), keep.item.rkey()),
            KeepIndexEntry::new(new_item.object_id(), new_item.rkey()),
        ],
    )
    .await;
    KeepRepository::put_index(&adapter, &keep.pin, &keep.index_store, &checked, &new_index)
        .await
        .expect("index 2");
    let reloaded = KeepRepository::load_state(
        &adapter,
        &keep.pin,
        &keep.head_store,
        &keep.index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("reload");
    assert_eq!(reloaded.index().index_seq(), 2);
}

#[tokio::test]
async fn row8_two_recovery_shares_confer_no_keep_or_castle_access() {
    let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
    publish_town(&adapter, "public").await;
    let keep = Keep::create(&adapter).await;
    let castle = castle_bundle();

    // Two of five shares are below the threshold.
    assert!(matches!(
        shamir::combine(&keep.shares[..2], keep.pin.pk_recovery()),
        Err(shamir::ShamirError::WrongShareCount { .. })
    ));
    let verified = keep.verified();
    assert!(matches!(
        recover_latest_epoch(
            &keep.shares[..2],
            &keep.pin,
            &keep.recovery_envelope,
            &verified
        ),
        Err(KeepError::Shamir(
            shamir::ShamirError::WrongShareCount { .. }
        ))
    ));

    // Three shares recover the epoch key; the shares alone do not.
    let recovered = recover_latest_epoch(
        &keep.shares[..3],
        &keep.pin,
        &keep.recovery_envelope,
        &verified,
    )
    .expect("3-of-5");
    assert_eq!(recovered.expose_secret(), keep.epoch_key.expose_secret());

    // A key derived from a share value is not the recovery key.
    let encoded = keep.shares[0].encode();
    let derived = XWingPrivateKey::from_root_seed(&RootSeed::from_bytes(
        encoded[8..40].try_into().expect("share value"),
    ));
    assert!(matches!(
        keep.recovery_envelope
            .open_recovery_verified(&keep.pin, &verified, &derived),
        Err(KeepError::RecoveryKeyMismatch) | Err(KeepError::Authentication)
    ));

    // Nor is share material Castle key material.
    let castle_head = castle.head.verified(&castle.pin).expect("castle head");
    let as_puk = Puk::from_seed(encoded[8..40].try_into().expect("share value"));
    assert!(matches!(
        castle
            .envelope
            .open_verified(&castle.pin, &castle_head, &as_puk),
        Err(keytog_core::castle::CastleError::PukMismatch)
            | Err(keytog_core::castle::CastleError::Authentication)
    ));

    // Town remains readable to the share holder, on the public path only.
    assert_eq!(town_entry_texts(&adapter).await, vec!["public".to_string()]);
    for value in kept_record_values(&adapter).await {
        assert_record_hides(&value, &keep_secrets(&keep));
    }
}

/// A one-device Castle whose epoch-1 key and item DEK are real, for the R2
/// independence legs.
struct CastleBundle {
    pin: TownTrustPin,
    head: CastleHead,
    puk: Puk,
    item: Citem,
    envelope: keytog_core::castle::Cenvelope,
}

fn castle_bundle() -> CastleBundle {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("tak");
    let pin = TownTrustPin::new(REPOSITORY, vault_id(), &tak.did_key()).expect("pin");
    let puk = Puk::from_seed(&[2u8; 32]);
    let member = CastleMember::new(
        CastleId::from_bytes([1u8; 16]),
        CastleId::from_bytes([2u8; 16]),
        &puk.public_key(),
        1,
        1,
    );
    let principal = DeviceSigningKey::from_seed(&[3u8; 32]).expect("principal");
    let device = CastleDevice::new(
        CastleId::from_bytes([3u8; 16]),
        member.member_id(),
        &principal.public_key(),
        &DeviceWrapKey::from_seed(&[103u8; 32]).public_key(),
        1,
    );
    let member_id = member.member_id();
    let head = CastleHead::genesis(&pin, &tak, member, vec![device]).expect("castle");
    let verified = head.verified(&pin).expect("verified");
    let epoch_key = EpochKey::from_bytes(1, [0x30; 32]);
    let item_dek = ObjectDek::from_bytes([0x31; 32]);
    let item = Citem::seal(
        &pin,
        &verified,
        &principal,
        CastleId::from_bytes([0x77; 16]),
        &epoch_key,
        &item_dek,
        vec![castle_blob()],
    )
    .expect("citem");
    let envelope =
        keytog_core::castle::Cenvelope::seal(&pin, &verified, &principal, member_id, &epoch_key)
            .expect("cenvelope");
    CastleBundle {
        pin,
        head,
        puk,
        item,
        envelope,
    }
}

fn castle_blob() -> BlobRef {
    let bytes = vec![3u8; 1_048_576];
    BlobRef {
        cid: atproto_dasl::compute_raw_cid(&bytes).to_string(),
        mime_type: CASTLE_BLOB_MIME.to_string(),
        size: 1_048_576,
    }
}
