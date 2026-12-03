//! Castle object and grant path integration tests.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use keytog_atproto::{
    CastleKeySource, CastleLoadLimits, CastleRepository, CastleUpdate, FileCastleHeadStore,
    HostileMutation, HostilePdsAdapter, MemoryAdapter, StorageAdapter, StorageError,
};
use keytog_core::castle::{
    CASTLE_BLOB_MIME, CastleDevice, CastleError, CastleHead, CastleId, CastleMember,
    CastlePayloadHeader, CastleRotationParams, Cenvelope, Citem, DeviceEnvelope, DeviceSigningKey,
    DeviceWrapKey, Grant, Puk,
};
use keytog_core::container::{
    ContainerError, ObjectContext, ObjectId, VaultId, ZoneId, seal_object,
};
use keytog_core::keys::{EpochKey, ObjectDek};
use keytog_core::town::{TakSigningKey, TownTrustPin};
use keytog_core::wire::BlobRef;

const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "keytog-castle-objects-{}-{}",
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

struct Fixture {
    pin: TownTrustPin,
    tak: TakSigningKey,
    head: CastleHead,
    principal: CastleMember,
    puk: Puk,
    signing: DeviceSigningKey,
    epoch_key: EpochKey,
    cenvelopes: Vec<Cenvelope>,
    device_envelopes: Vec<DeviceEnvelope>,
}

fn fixture() -> Fixture {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = TownTrustPin::new(REPOSITORY, VaultId::new([0x11; 16]), &tak.did_key()).expect("pin");
    let puk = Puk::from_seed(&[2u8; 32]);
    let principal = CastleMember::new(
        CastleId::from_bytes([1u8; 16]),
        CastleId::from_bytes([2u8; 16]),
        &puk.public_key(),
        1,
        1,
    );
    let signing = DeviceSigningKey::from_seed(&[3u8; 32]).expect("signing");
    let device = CastleDevice::new(
        CastleId::from_bytes([3u8; 16]),
        principal.member_id(),
        &signing.public_key(),
        &DeviceWrapKey::from_seed(&[103u8; 32]).public_key(),
        1,
    );
    let head =
        CastleHead::genesis(&pin, &tak, principal.clone(), vec![device.clone()]).expect("genesis");
    let epoch_key = EpochKey::from_bytes(1, [0x30; 32]);
    let verified = head.verified(&pin).expect("head");
    let cenvelopes = vec![
        Cenvelope::seal(&pin, &verified, &signing, principal.member_id(), &epoch_key)
            .expect("cenvelope"),
    ];
    let device_envelopes = vec![
        DeviceEnvelope::seal(&pin, &verified, &signing, device.device_id(), &puk)
            .expect("device envelope"),
    ];
    Fixture {
        pin,
        tak,
        head,
        principal,
        puk,
        signing,
        epoch_key,
        cenvelopes,
        device_envelopes,
    }
}

struct Open {
    adapter: MemoryAdapter,
    store: FileCastleHeadStore,
    _dir: TestDir,
}

async fn initialized(fixture: &Fixture) -> Open {
    let dir = TestDir::new();
    let store = FileCastleHeadStore::open(&dir.0.join("heads.jsonl"), &fixture.pin)
        .await
        .expect("store");
    let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
    CastleRepository::initialize(
        &adapter,
        &fixture.pin,
        &store,
        &fixture.head,
        &fixture.cenvelopes,
        &fixture.device_envelopes,
        &[],
    )
    .await
    .expect("initialize");
    Open {
        adapter,
        store,
        _dir: dir,
    }
}

fn context(fixture: &Fixture, object_id: CastleId, epoch: u64) -> ObjectContext {
    ObjectContext {
        vault_id: fixture.pin.vault_id(),
        zone_id: ZoneId::Castle,
        epoch,
        object_id: ObjectId::new(*object_id.as_bytes()),
    }
}

async fn upload_chunks(
    adapter: &MemoryAdapter,
    sealed: &keytog_core::container::SealedObject,
) -> Vec<BlobRef> {
    let mut blobs = Vec::new();
    for chunk in sealed.chunks() {
        blobs.push(
            adapter
                .upload_blob(chunk, CASTLE_BLOB_MIME)
                .await
                .expect("upload"),
        );
    }
    blobs
}

fn seal_payload(
    header: &CastlePayloadHeader,
    content: &[u8],
    dek: &ObjectDek,
    context: &ObjectContext,
) -> keytog_core::container::SealedObject {
    let plaintext = header.encode_with_content(content).expect("header");
    seal_object(&plaintext, dek, context).expect("seal")
}

#[tokio::test]
async fn whole_castle_object_round_trips_without_plaintext_metadata() {
    let fixture = fixture();
    let open = initialized(&fixture).await;
    let state = CastleRepository::load_state(
        &open.adapter,
        &fixture.pin,
        &open.store,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let object_id = CastleId::from_bytes([0x77; 16]);
    let dek = ObjectDek::from_bytes([7u8; 32]);
    let mut header = CastlePayloadHeader::from_unix(1_700_000_000, "file").expect("header");
    header.name = Some("secret-plan.txt".to_string());
    header.media_type = Some("text/plain".to_string());
    let sealed = seal_payload(
        &header,
        b"the castle content",
        &dek,
        &context(&fixture, object_id, 1),
    );
    let blobs = upload_chunks(&open.adapter, &sealed).await;
    let item = Citem::seal(
        &fixture.pin,
        &fixture.head.verified(&fixture.pin).expect("head"),
        &fixture.signing,
        object_id,
        &fixture.epoch_key,
        &dek,
        blobs,
    )
    .expect("item");
    CastleRepository::append_item(&open.adapter, &fixture.pin, &checked, &item)
        .await
        .expect("append");

    let items = CastleRepository::list_items(
        &open.adapter,
        &fixture.pin,
        &state,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("list");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].item().object_id(), object_id);

    let object = CastleRepository::load_object(
        &open.adapter,
        &fixture.pin,
        &state,
        &item.rkey().to_text(),
        &CastleKeySource {
            epoch_key: &fixture.epoch_key,
            member_id: fixture.principal.member_id(),
            puk: &fixture.puk,
        },
        &CastleLoadLimits::default(),
    )
    .await
    .expect("load");
    assert_eq!(object.header(), &header);
    assert_eq!(object.content(), b"the castle content");
    let public = serde_json::to_string(&item).expect("json");
    assert!(!public.contains("secret-plan.txt"));
    assert!(!public.contains("logicalCreatedAt"));
    for chunk in sealed.chunks() {
        let text = String::from_utf8_lossy(chunk);
        assert!(!text.contains("secret-plan.txt"));
    }
}

#[tokio::test]
async fn verify_item_dek_binds_the_payload_to_the_item_context() {
    let fixture = fixture();
    let open = initialized(&fixture).await;
    let state = CastleRepository::load_state(
        &open.adapter,
        &fixture.pin,
        &open.store,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("state");
    let head = fixture.head.verified(&fixture.pin).expect("head");
    let object_id = CastleId::from_bytes([0x7d; 16]);
    let dek = ObjectDek::from_bytes([0x1d; 32]);
    let header = CastlePayloadHeader::from_unix(1_700_000_000, "file").expect("header");
    let blobs = upload_chunks(
        &open.adapter,
        &seal_payload(
            &header,
            b"verified payload",
            &dek,
            &context(&fixture, object_id, 1),
        ),
    )
    .await;
    let item = Citem::seal(
        &fixture.pin,
        &head,
        &fixture.signing,
        object_id,
        &fixture.epoch_key,
        &dek,
        blobs.clone(),
    )
    .expect("item");

    CastleRepository::verify_item_dek(
        &open.adapter,
        &fixture.pin,
        &state,
        &item,
        &dek,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("matching DEK");

    let wrong = ObjectDek::from_bytes([0x1e; 32]);
    assert!(matches!(
        CastleRepository::verify_item_dek(
            &open.adapter,
            &fixture.pin,
            &state,
            &item,
            &wrong,
            &CastleLoadLimits::default(),
        )
        .await,
        Err(StorageError::Container(ContainerError::Authentication))
    ));

    let other_id = CastleId::from_bytes([0x7e; 16]);
    let other_dek = ObjectDek::from_bytes([0x1f; 32]);
    let other = Citem::seal(
        &fixture.pin,
        &head,
        &fixture.signing,
        other_id,
        &fixture.epoch_key,
        &other_dek,
        upload_chunks(
            &open.adapter,
            &seal_payload(
                &header,
                b"other payload",
                &other_dek,
                &context(&fixture, other_id, 1),
            ),
        )
        .await,
    )
    .expect("other item");
    CastleRepository::verify_item_dek(
        &open.adapter,
        &fixture.pin,
        &state,
        &other,
        &other_dek,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("other matching DEK");
    assert!(matches!(
        CastleRepository::verify_item_dek(
            &open.adapter,
            &fixture.pin,
            &state,
            &item,
            &other_dek,
            &CastleLoadLimits::default(),
        )
        .await,
        Err(StorageError::Container(ContainerError::Authentication))
    ));

    let wrong_object = Citem::seal(
        &fixture.pin,
        &head,
        &fixture.signing,
        other_id,
        &fixture.epoch_key,
        &dek,
        blobs.clone(),
    )
    .expect("wrong object item");
    assert!(matches!(
        CastleRepository::verify_item_dek(
            &open.adapter,
            &fixture.pin,
            &state,
            &wrong_object,
            &dek,
            &CastleLoadLimits::default(),
        )
        .await,
        Err(StorageError::Container(ContainerError::Authentication))
    ));

    let wrong_epoch_blobs = upload_chunks(
        &open.adapter,
        &seal_payload(
            &header,
            b"wrong epoch",
            &dek,
            &context(&fixture, object_id, 2),
        ),
    )
    .await;
    let wrong_epoch = Citem::seal(
        &fixture.pin,
        &head,
        &fixture.signing,
        object_id,
        &fixture.epoch_key,
        &dek,
        wrong_epoch_blobs,
    )
    .expect("wrong epoch item");
    assert!(matches!(
        CastleRepository::verify_item_dek(
            &open.adapter,
            &fixture.pin,
            &state,
            &wrong_epoch,
            &dek,
            &CastleLoadLimits::default(),
        )
        .await,
        Err(StorageError::Container(ContainerError::Authentication))
    ));
}

#[tokio::test]
async fn verify_item_dek_rejects_truncated_and_altered_blobs() {
    let fixture = fixture();
    let open = initialized(&fixture).await;
    let state = CastleRepository::load_state(
        &open.adapter,
        &fixture.pin,
        &open.store,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("state");
    let head = fixture.head.verified(&fixture.pin).expect("head");
    let object_id = CastleId::from_bytes([0x7f; 16]);
    let dek = ObjectDek::from_bytes([0x20; 32]);
    let header = CastlePayloadHeader::from_unix(1_700_000_000, "file").expect("header");
    let sealed = seal_payload(
        &header,
        &vec![0x42; 1_100_000],
        &dek,
        &context(&fixture, object_id, 1),
    );
    let blobs = upload_chunks(&open.adapter, &sealed).await;
    assert!(blobs.len() > 1, "the fixture must span multiple blobs");
    let full = Citem::seal(
        &fixture.pin,
        &head,
        &fixture.signing,
        object_id,
        &fixture.epoch_key,
        &dek,
        blobs.clone(),
    )
    .expect("full item");
    let truncated = Citem::seal(
        &fixture.pin,
        &head,
        &fixture.signing,
        object_id,
        &fixture.epoch_key,
        &dek,
        blobs[..1].to_vec(),
    )
    .expect("truncated item");
    assert!(matches!(
        CastleRepository::verify_item_dek(
            &open.adapter,
            &fixture.pin,
            &state,
            &truncated,
            &dek,
            &CastleLoadLimits::default(),
        )
        .await,
        Err(StorageError::Container(_))
    ));

    let empty = MemoryAdapter::new(REPOSITORY).expect("empty adapter");
    assert!(matches!(
        CastleRepository::verify_item_dek(
            &empty,
            &fixture.pin,
            &state,
            &full,
            &dek,
            &CastleLoadLimits::default(),
        )
        .await,
        Err(StorageError::NotFound)
    ));

    let hostile = HostilePdsAdapter::new(
        open.adapter,
        HostileMutation::CorruptBlob {
            cid: blobs[0].cid.clone(),
        },
    );
    assert!(matches!(
        CastleRepository::verify_item_dek(
            &hostile,
            &fixture.pin,
            &state,
            &full,
            &dek,
            &CastleLoadLimits::default(),
        )
        .await,
        Err(StorageError::CidMismatch | StorageError::SizeMismatch)
    ));
}

#[tokio::test]
async fn append_item_requires_every_blob_before_writing() {
    let fixture = fixture();
    let open = initialized(&fixture).await;
    let state = CastleRepository::load_state(
        &open.adapter,
        &fixture.pin,
        &open.store,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let object_id = CastleId::from_bytes([0x78; 16]);
    let dek = ObjectDek::from_bytes([8u8; 32]);
    let header = CastlePayloadHeader::from_unix(1_700_000_000, "file").expect("header");
    let sealed = seal_payload(
        &header,
        b"missing blob",
        &dek,
        &context(&fixture, object_id, 1),
    );
    let mut blobs = upload_chunks(&open.adapter, &sealed).await;
    let missing = blobs.pop().expect("blob");
    // Remove the uploaded blob from a fresh adapter view by using its CID in a
    // citem against an adapter that never received it.
    let empty = MemoryAdapter::new(REPOSITORY).expect("memory");
    let item = Citem::seal(
        &fixture.pin,
        &fixture.head.verified(&fixture.pin).expect("head"),
        &fixture.signing,
        object_id,
        &fixture.epoch_key,
        &dek,
        blobs.into_iter().chain(std::iter::once(missing)).collect(),
    )
    .expect("item");
    assert!(matches!(
        CastleRepository::append_item(&empty, &fixture.pin, &checked, &item).await,
        Err(StorageError::NotFound)
    ));
    assert!(
        empty
            .get_record("dev.keytog.citem", &item.rkey().to_text())
            .await
            .expect("get")
            .is_none()
    );
}

#[tokio::test]
async fn mousehole_object_requires_a_matching_grant() {
    let fixture = fixture();
    let open = initialized(&fixture).await;
    let state = CastleRepository::load_state(
        &open.adapter,
        &fixture.pin,
        &open.store,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let object_id = CastleId::from_bytes([0x79; 16]);
    let dek = ObjectDek::from_bytes([9u8; 32]);
    let header = CastlePayloadHeader::from_unix(1_700_000_000, "file").expect("header");
    let sealed = seal_payload(
        &header,
        b"mousehole",
        &dek,
        &context(&fixture, object_id, 1),
    );
    let blobs = upload_chunks(&open.adapter, &sealed).await;
    let item = Citem::seal_mousehole(
        &fixture.pin,
        &fixture.head.verified(&fixture.pin).expect("head"),
        &fixture.signing,
        object_id,
        blobs,
    )
    .expect("mousehole");
    CastleRepository::append_item(&open.adapter, &fixture.pin, &checked, &item)
        .await
        .expect("append");
    let key_source = CastleKeySource {
        epoch_key: &fixture.epoch_key,
        member_id: fixture.principal.member_id(),
        puk: &fixture.puk,
    };
    assert!(matches!(
        CastleRepository::load_object(
            &open.adapter,
            &fixture.pin,
            &state,
            &item.rkey().to_text(),
            &key_source,
            &CastleLoadLimits::default(),
        )
        .await,
        Err(StorageError::Castle(CastleError::NotGranted))
    ));

    let grant = keytog_core::castle::Grant::seal(
        &fixture.pin,
        &fixture.head.verified(&fixture.pin).expect("head"),
        &fixture.signing,
        &item,
        fixture.principal.member_id(),
        &dek,
    )
    .expect("grant");
    CastleRepository::append_grant(&open.adapter, &fixture.pin, &checked, &item, &grant)
        .await
        .expect("append grant");
    let state = CastleRepository::load_state(
        &open.adapter,
        &fixture.pin,
        &open.store,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("state");
    let object = CastleRepository::load_object(
        &open.adapter,
        &fixture.pin,
        &state,
        &item.rkey().to_text(),
        &key_source,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("load");
    assert_eq!(object.content(), b"mousehole");
    let wrong = Puk::from_seed(&[0x55; 32]);
    assert!(matches!(
        CastleRepository::load_object(
            &open.adapter,
            &fixture.pin,
            &state,
            &item.rkey().to_text(),
            &CastleKeySource {
                epoch_key: &fixture.epoch_key,
                member_id: fixture.principal.member_id(),
                puk: &wrong,
            },
            &CastleLoadLimits::default(),
        )
        .await,
        Err(StorageError::Castle(CastleError::PukMismatch))
    ));
}

#[tokio::test]
async fn mousehole_read_tries_every_grant_until_the_payload_opens() {
    let fixture = fixture();
    let open = initialized(&fixture).await;
    let state = CastleRepository::load_state(
        &open.adapter,
        &fixture.pin,
        &open.store,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let object_id = CastleId::from_bytes([0x7c; 16]);
    let header = CastlePayloadHeader::from_unix(1_700_000_000, "file").expect("header");
    let placeholder_dek = ObjectDek::from_bytes([0x0c; 32]);
    let preliminary = Citem::seal_mousehole(
        &fixture.pin,
        &fixture.head.verified(&fixture.pin).expect("head"),
        &fixture.signing,
        object_id,
        upload_chunks(
            &open.adapter,
            &seal_payload(
                &header,
                b"grant-order placeholder",
                &placeholder_dek,
                &context(&fixture, object_id, 1),
            ),
        )
        .await,
    )
    .expect("preliminary item");
    let grant_a_dek = ObjectDek::from_bytes([0x0d; 32]);
    let grant_b_dek = ObjectDek::from_bytes([0x0e; 32]);
    let grant_a = Grant::seal(
        &fixture.pin,
        &fixture.head.verified(&fixture.pin).expect("head"),
        &fixture.signing,
        &preliminary,
        fixture.principal.member_id(),
        &grant_a_dek,
    )
    .expect("grant a");
    let grant_b = Grant::seal(
        &fixture.pin,
        &fixture.head.verified(&fixture.pin).expect("head"),
        &fixture.signing,
        &preliminary,
        fixture.principal.member_id(),
        &grant_b_dek,
    )
    .expect("grant b");
    let (wrong, correct, correct_dek) = if grant_a.rkey() < grant_b.rkey() {
        (grant_a, grant_b, grant_b_dek)
    } else {
        (grant_b, grant_a, grant_a_dek)
    };
    let item = Citem::seal_mousehole(
        &fixture.pin,
        &fixture.head.verified(&fixture.pin).expect("head"),
        &fixture.signing,
        object_id,
        upload_chunks(
            &open.adapter,
            &seal_payload(
                &header,
                b"second grant wins",
                &correct_dek,
                &context(&fixture, object_id, 1),
            ),
        )
        .await,
    )
    .expect("item");
    CastleRepository::append_item(&open.adapter, &fixture.pin, &checked, &item)
        .await
        .expect("append item");
    CastleRepository::append_grant(&open.adapter, &fixture.pin, &checked, &item, &wrong)
        .await
        .expect("append wrong grant");
    CastleRepository::append_grant(&open.adapter, &fixture.pin, &checked, &item, &correct)
        .await
        .expect("append correct grant");

    let state = CastleRepository::load_state(
        &open.adapter,
        &fixture.pin,
        &open.store,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("state");
    assert_eq!(state.grants().len(), 2);
    let mut ordered: Vec<&Grant> = state.grants().iter().collect();
    ordered.sort_by_key(|grant| grant.rkey());
    assert_eq!(
        ordered[0].rkey(),
        wrong.rkey(),
        "the wrong grant must be tried first"
    );
    let object = CastleRepository::load_object(
        &open.adapter,
        &fixture.pin,
        &state,
        &item.rkey().to_text(),
        &CastleKeySource {
            epoch_key: &fixture.epoch_key,
            member_id: fixture.principal.member_id(),
            puk: &fixture.puk,
        },
        &CastleLoadLimits::default(),
    )
    .await
    .expect("load through the valid grant");
    assert_eq!(object.content(), b"second grant wins");
}

#[tokio::test]
async fn historical_epoch_objects_follow_the_signed_link() {
    let fixture = fixture();
    let open = initialized(&fixture).await;
    let state = CastleRepository::load_state(
        &open.adapter,
        &fixture.pin,
        &open.store,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let object_id = CastleId::from_bytes([0x7a; 16]);
    let dek = ObjectDek::from_bytes([0x0a; 32]);
    let header = CastlePayloadHeader::from_unix(1_700_000_000, "file").expect("header");
    let sealed = seal_payload(
        &header,
        b"old epoch",
        &dek,
        &context(&fixture, object_id, 1),
    );
    let blobs = upload_chunks(&open.adapter, &sealed).await;
    let old_item = Citem::seal(
        &fixture.pin,
        &fixture.head.verified(&fixture.pin).expect("head"),
        &fixture.signing,
        object_id,
        &fixture.epoch_key,
        &dek,
        blobs,
    )
    .expect("item");
    CastleRepository::append_item(&open.adapter, &fixture.pin, &checked, &old_item)
        .await
        .expect("append");

    let next_key = EpochKey::from_bytes(2, [0x31; 32]);
    let plan = fixture
        .head
        .verified(&fixture.pin)
        .expect("head")
        .rotate_epoch(CastleRotationParams {
            trust_pin: &fixture.pin,
            tak: &fixture.tak,
            principal_signer: &fixture.signing,
            current_epoch_key: &fixture.epoch_key,
            next_epoch_key: &next_key,
        })
        .expect("rotation");
    CastleRepository::update_head(
        &open.adapter,
        &fixture.pin,
        &open.store,
        &checked,
        CastleUpdate {
            head: plan.head(),
            cenvelopes: plan.cenvelopes(),
            device_envelopes: &[],
            rotations: &[],
            epoch_links: std::slice::from_ref(plan.epoch_link()),
        },
    )
    .await
    .expect("update");
    let state = CastleRepository::load_state(
        &open.adapter,
        &fixture.pin,
        &open.store,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("new state");
    assert_eq!(state.head().epoch(), 2);
    let object = CastleRepository::load_object(
        &open.adapter,
        &fixture.pin,
        &state,
        &old_item.rkey().to_text(),
        &CastleKeySource {
            epoch_key: &next_key,
            member_id: fixture.principal.member_id(),
            puk: &fixture.puk,
        },
        &CastleLoadLimits::default(),
    )
    .await
    .expect("historical object");
    assert_eq!(object.content(), b"old epoch");

    // A removed holder with only the old epoch key cannot open a new object.
    let new_item = Citem::seal(
        &fixture.pin,
        &plan.head().verified(&fixture.pin).expect("new head"),
        &fixture.signing,
        CastleId::from_bytes([0x7b; 16]),
        &next_key,
        &ObjectDek::from_bytes([0x0b; 32]),
        upload_chunks(
            &open.adapter,
            &seal_payload(
                &CastlePayloadHeader::from_unix(1_700_000_001, "file").expect("header"),
                b"new epoch",
                &ObjectDek::from_bytes([0x0b; 32]),
                &context(&fixture, CastleId::from_bytes([0x7b; 16]), 2),
            ),
        )
        .await,
    )
    .expect("new item");
    CastleRepository::append_item(
        &open.adapter,
        &fixture.pin,
        &state.require_checked().expect("checked"),
        &new_item,
    )
    .await
    .expect("append new");
    assert!(matches!(
        CastleRepository::load_object(
            &open.adapter,
            &fixture.pin,
            &state,
            &new_item.rkey().to_text(),
            &CastleKeySource {
                epoch_key: &fixture.epoch_key,
                member_id: fixture.principal.member_id(),
                puk: &fixture.puk,
            },
            &CastleLoadLimits::default(),
        )
        .await,
        Err(StorageError::Castle(CastleError::Authentication))
    ));
}

#[tokio::test]
async fn list_items_enforces_the_item_cap() {
    let fixture = fixture();
    let open = initialized(&fixture).await;
    let state = CastleRepository::load_state(
        &open.adapter,
        &fixture.pin,
        &open.store,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    for (object_byte, dek_byte) in [(0x7c, 0x20), (0x7d, 0x21)] {
        let object_id = CastleId::from_bytes([object_byte; 16]);
        let dek = ObjectDek::from_bytes([dek_byte; 32]);
        let sealed = seal_payload(
            &CastlePayloadHeader::from_unix(1_700_000_000, "file").expect("header"),
            b"capped",
            &dek,
            &context(&fixture, object_id, 1),
        );
        let blobs = upload_chunks(&open.adapter, &sealed).await;
        let item = Citem::seal(
            &fixture.pin,
            &fixture.head.verified(&fixture.pin).expect("head"),
            &fixture.signing,
            object_id,
            &fixture.epoch_key,
            &dek,
            blobs,
        )
        .expect("item");
        CastleRepository::append_item(&open.adapter, &fixture.pin, &checked, &item)
            .await
            .expect("append");
    }
    let limits = CastleLoadLimits {
        max_items: 1,
        ..CastleLoadLimits::default()
    };
    assert!(matches!(
        CastleRepository::list_items(&open.adapter, &fixture.pin, &state, &limits).await,
        Err(StorageError::ResourceLimit)
    ));
}

#[tokio::test]
async fn a_missing_grant_is_not_reported_as_a_resource_limit() {
    let fixture = fixture();
    let open = initialized(&fixture).await;
    let state = CastleRepository::load_state(
        &open.adapter,
        &fixture.pin,
        &open.store,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");

    let granted_id = CastleId::from_bytes([0x7a; 16]);
    let granted_dek = ObjectDek::from_bytes([0x0a; 32]);
    let granted_blobs = upload_chunks(
        &open.adapter,
        &seal_payload(
            &CastlePayloadHeader::from_unix(1_700_000_000, "file").expect("header"),
            b"granted",
            &granted_dek,
            &context(&fixture, granted_id, 1),
        ),
    )
    .await;
    let granted = Citem::seal_mousehole(
        &fixture.pin,
        &fixture.head.verified(&fixture.pin).expect("head"),
        &fixture.signing,
        granted_id,
        granted_blobs,
    )
    .expect("granted item");
    CastleRepository::append_item(&open.adapter, &fixture.pin, &checked, &granted)
        .await
        .expect("append granted item");
    let grant = keytog_core::castle::Grant::seal(
        &fixture.pin,
        &fixture.head.verified(&fixture.pin).expect("head"),
        &fixture.signing,
        &granted,
        fixture.principal.member_id(),
        &granted_dek,
    )
    .expect("grant");
    CastleRepository::append_grant(&open.adapter, &fixture.pin, &checked, &granted, &grant)
        .await
        .expect("append grant");

    let missing_id = CastleId::from_bytes([0x7b; 16]);
    let missing_dek = ObjectDek::from_bytes([0x0b; 32]);
    let missing_blobs = upload_chunks(
        &open.adapter,
        &seal_payload(
            &CastlePayloadHeader::from_unix(1_700_000_000, "file").expect("header"),
            b"missing",
            &missing_dek,
            &context(&fixture, missing_id, 1),
        ),
    )
    .await;
    let missing = Citem::seal_mousehole(
        &fixture.pin,
        &fixture.head.verified(&fixture.pin).expect("head"),
        &fixture.signing,
        missing_id,
        missing_blobs,
    )
    .expect("missing item");
    CastleRepository::append_item(&open.adapter, &fixture.pin, &checked, &missing)
        .await
        .expect("append missing item");

    let limits = CastleLoadLimits {
        max_grants: 1,
        ..CastleLoadLimits::default()
    };
    let state = CastleRepository::load_state(&open.adapter, &fixture.pin, &open.store, &limits)
        .await
        .expect("bounded state");
    let key_source = CastleKeySource {
        epoch_key: &fixture.epoch_key,
        member_id: fixture.principal.member_id(),
        puk: &fixture.puk,
    };
    assert!(matches!(
        CastleRepository::load_object(
            &open.adapter,
            &fixture.pin,
            &state,
            &missing.rkey().to_text(),
            &key_source,
            &limits,
        )
        .await,
        Err(StorageError::Castle(CastleError::NotGranted))
    ));
}

#[tokio::test]
async fn post_rotation_rejects_old_epoch_append_while_allowing_epoch1_read_and_epoch2_write() {
    let fixture = fixture();
    let open = initialized(&fixture).await;
    let state_v1 = CastleRepository::load_state(
        &open.adapter,
        &fixture.pin,
        &open.store,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("state v1");
    let checked_v1 = state_v1.require_checked().expect("checked v1");

    // Append an epoch-1 item before rotation.
    let epoch1_id = CastleId::from_bytes([0x81; 16]);
    let epoch1_dek = ObjectDek::from_bytes([0x1a; 32]);
    let epoch1_header = CastlePayloadHeader::from_unix(1_700_000_100, "file").expect("header");
    let epoch1_sealed = seal_payload(
        &epoch1_header,
        b"epoch-1 item",
        &epoch1_dek,
        &context(&fixture, epoch1_id, 1),
    );
    let epoch1_blobs = upload_chunks(&open.adapter, &epoch1_sealed).await;
    let verified_v1 = fixture.head.verified(&fixture.pin).expect("verified v1");
    let epoch1_item = Citem::seal(
        &fixture.pin,
        &verified_v1,
        &fixture.signing,
        epoch1_id,
        &fixture.epoch_key,
        &epoch1_dek,
        epoch1_blobs,
    )
    .expect("epoch1 item");
    CastleRepository::append_item(&open.adapter, &fixture.pin, &checked_v1, &epoch1_item)
        .await
        .expect("append epoch1 before rotation");

    // Rotate to epoch 2.
    let next_key = EpochKey::from_bytes(2, [0x42; 32]);
    let plan = verified_v1
        .rotate_epoch(CastleRotationParams {
            trust_pin: &fixture.pin,
            tak: &fixture.tak,
            principal_signer: &fixture.signing,
            current_epoch_key: &fixture.epoch_key,
            next_epoch_key: &next_key,
        })
        .expect("rotation");
    CastleRepository::update_head(
        &open.adapter,
        &fixture.pin,
        &open.store,
        &checked_v1,
        CastleUpdate {
            head: plan.head(),
            cenvelopes: plan.cenvelopes(),
            device_envelopes: &[],
            rotations: &[],
            epoch_links: std::slice::from_ref(plan.epoch_link()),
        },
    )
    .await
    .expect("update head to epoch 2");

    let state_v2 = CastleRepository::load_state(
        &open.adapter,
        &fixture.pin,
        &open.store,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("state v2");
    assert_eq!(state_v2.head().epoch(), 2);
    let checked_v2 = state_v2.require_checked().expect("checked v2");

    // Old-epoch write against the rotated head must fail at append_item.
    let stale_id = CastleId::from_bytes([0x82; 16]);
    let stale_dek = ObjectDek::from_bytes([0x1b; 32]);
    let stale_sealed = seal_payload(
        &CastlePayloadHeader::from_unix(1_700_000_101, "file").expect("header"),
        b"stale epoch-1 write",
        &stale_dek,
        &context(&fixture, stale_id, 1),
    );
    let stale_blobs = upload_chunks(&open.adapter, &stale_sealed).await;
    let stale_item = Citem::seal(
        &fixture.pin,
        &verified_v1,
        &fixture.signing,
        stale_id,
        &fixture.epoch_key,
        &stale_dek,
        stale_blobs,
    )
    .expect("stale item");
    assert!(
        CastleRepository::append_item(&open.adapter, &fixture.pin, &checked_v2, &stale_item)
            .await
            .is_err()
    );

    // Historical epoch-1 read succeeds against the same epoch-2 head.
    let loaded_v1 = CastleRepository::load_object(
        &open.adapter,
        &fixture.pin,
        &state_v2,
        &epoch1_item.rkey().to_text(),
        &CastleKeySource {
            epoch_key: &next_key,
            member_id: fixture.principal.member_id(),
            puk: &fixture.puk,
        },
        &CastleLoadLimits::default(),
    )
    .await
    .expect("read epoch1 item against epoch2 head");
    assert_eq!(loaded_v1.content(), b"epoch-1 item");

    // Current epoch-2 write succeeds against the same epoch-2 head.
    let verified_v2 = plan.head().verified(&fixture.pin).expect("verified v2");
    let epoch2_id = CastleId::from_bytes([0x83; 16]);
    let epoch2_dek = ObjectDek::from_bytes([0x1c; 32]);
    let epoch2_sealed = seal_payload(
        &CastlePayloadHeader::from_unix(1_700_000_102, "file").expect("header"),
        b"epoch-2 item",
        &epoch2_dek,
        &context(&fixture, epoch2_id, 2),
    );
    let epoch2_blobs = upload_chunks(&open.adapter, &epoch2_sealed).await;
    let epoch2_item = Citem::seal(
        &fixture.pin,
        &verified_v2,
        &fixture.signing,
        epoch2_id,
        &next_key,
        &epoch2_dek,
        epoch2_blobs,
    )
    .expect("epoch2 item");
    CastleRepository::append_item(&open.adapter, &fixture.pin, &checked_v2, &epoch2_item)
        .await
        .expect("append epoch2 item");
}
