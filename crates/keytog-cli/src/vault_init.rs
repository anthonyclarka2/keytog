//! `vault init` ceremony: pins, keys, shares, genesis records, and config.
//!
//! The signer file and recovery shares are durably published before any
//! replica record is committed, and the vault config is published last. An
//! interrupted init therefore leaves no active config; a failure after secret
//! publication leaves usable key material rather than records without keys. A
//! retry refuses an existing signer file or non-empty share directory instead
//! of silently replacing material.

use std::path::Path;

use keytog_atproto::space::{
    SpaceCompat, SpaceCompatStatus, space_compat_for, space_unsupported_reason,
};
use keytog_atproto::{
    FileAnchorPublisher, FileCastleHeadStore, FileKeepHeadStore, FileKeepIndexStore,
    LocalReplicaAdapter, StorageAdapter, TownRepository,
};
use keytog_core::castle::{CastleDevice, CastleHead, CastleMember, Cenvelope, DeviceEnvelope, Puk};
use keytog_core::container::{ObjectContext, VaultId, ZoneId, seal_object};
use keytog_core::keep::{KeepDevice, KeepGenesis, KeepIndex, KeepIndexPayloadV1};
use keytog_core::keys::ObjectDek;
use keytog_core::shamir::Share;
use keytog_core::town::{
    PublisherDelegation, TownHead, TownManifest, TownTrustPin, vault_id_to_string,
};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::authority::AuthorityFile;
use crate::cli::{StorageArg, VaultInitArgs};
use crate::error::CliError;
use crate::signer::SignerFile;
use crate::vault::{
    SPACE_CONFIDENTIALITY_CAVEAT, StoragePlacement, VAULT_VERSION, VaultConfig, encode_base64,
    write_new_owner_only, write_new_vault,
};

const BASE64: data_encoding::Encoding = data_encoding::BASE64;
const DELEGATION_SECONDS: u64 = 10 * 365 * 24 * 60 * 60;

/// Creates the pinned vault configuration and protected key material.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` for invalid arguments,
/// `conflict` for an existing output, and `internal` for I/O or entropy
/// failures.
pub async fn init(
    vault_path: &Path,
    signer_path: &Path,
    authority_path: &Path,
    args: &VaultInitArgs,
    production: bool,
    allow_placeholder_namespace: bool,
) -> Result<(), CliError> {
    if production {
        return Err(CliError::config(
            "production writes are blocked while the dev.keytog namespace is compiled in",
        ));
    }
    if args.namespace != crate::vault::PLACEHOLDER_NAMESPACE {
        return Err(CliError::config(
            "unsupported namespace; the dev.keytog placeholder is compiled in",
        ));
    }
    if !allow_placeholder_namespace {
        return Err(CliError::config(
            "vault init writes dev.keytog.* placeholder records; pass --allow-placeholder-namespace to acknowledge the placeholder namespace",
        ));
    }
    validate_recovery(args)?;
    if vault_path.exists() {
        return Err(CliError::conflict("vault file already exists"));
    }
    if signer_path.exists() {
        return Err(CliError::conflict("signer file already exists"));
    }
    if authority_path == signer_path {
        return Err(CliError::config(
            "authority and signer files must be different paths",
        ));
    }
    if authority_path == vault_path {
        return Err(CliError::config(
            "authority and vault files must be different paths",
        ));
    }
    if authority_path.exists() {
        return Err(CliError::conflict("authority file already exists"));
    }
    ensure_empty_or_missing(&args.share_dir)?;

    let now = unix_now();
    let status = space_compat_for(&args.pds_url, i64::try_from(now).unwrap_or(i64::MAX));
    let selection = select_storage(
        args.storage,
        args.space_did.as_deref(),
        &args.pds_url,
        status,
    )?;
    if selection.confidentiality_caveat {
        eprintln!("keytog: {SPACE_CONFIDENTIALITY_CAVEAT}");
    }
    if let Some(reason) = &selection.fallback_reason {
        eprintln!("keytog: warning: {reason}");
    }
    eprintln!(
        "keytog: WARNING: writing dev.keytog.* placeholder records; this namespace is not production-safe"
    );

    let mut vault_bytes = [0u8; 16];
    getrandom::fill(&mut vault_bytes)
        .map_err(|_| CliError::internal("operating-system entropy is unavailable"))?;
    let vault_id = VaultId::new(vault_bytes);
    let vault_id_text = vault_id_to_string(vault_id);

    let signer = SignerFile::generate()?;
    let authority = AuthorityFile::generate()?;
    let tak = authority.tak()?;
    let publisher = signer.publisher()?;
    let signing = signer.device_signing()?;
    let wrapping = signer.device_wrap()?;

    let town_pin = TownTrustPin::new(&args.repository_did, vault_id, &tak.did_key())
        .map_err(|error| CliError::config(error.to_string()))?;
    let not_after = now.saturating_add(DELEGATION_SECONDS);
    let delegation = PublisherDelegation::new(
        vault_id,
        &args.repository_did,
        &publisher.public_key(),
        now,
        not_after,
        &tak,
    )?;
    let manifest = TownManifest::new(&town_pin, 1, now, &tak, vec![delegation])?;
    let town_head = TownHead::genesis(&manifest, &town_pin, now, &tak)?;

    let puk = Puk::generate()?;
    let puk_id = keytog_core::castle::CastleId::generate()?;
    let member_id = signer.castle_member()?;
    let device_id = signer.castle_device()?;
    let principal = CastleMember::new(member_id, puk_id, &puk.public_key(), 1, 1);
    let castle_device = CastleDevice::new(
        device_id,
        member_id,
        &signing.public_key(),
        &wrapping.public_key(),
        1,
    );
    let castle_head = CastleHead::genesis(&town_pin, &tak, principal.clone(), vec![castle_device])?;
    let castle_verified = castle_head.verified(&town_pin)?;
    let castle_epoch = keytog_core::keys::EpochKey::generate(1)?;
    let cenvelope = Cenvelope::seal(
        &town_pin,
        &castle_verified,
        &signing,
        member_id,
        &castle_epoch,
    )?;
    let device_envelope =
        DeviceEnvelope::seal(&town_pin, &castle_verified, &signing, device_id, &puk)?;

    let keep_device_id = signer.keep_device()?;
    let keep_device = KeepDevice::new(
        keep_device_id,
        &signing.public_key(),
        &wrapping.public_key(),
        1,
    );
    let genesis = KeepGenesis::generate_with_shares(
        &args.repository_did,
        vault_id,
        &signing,
        vec![keep_device],
        args.recovery_threshold,
        args.recovery_share_count,
    )?;
    let keep_pin = genesis.pin().clone();
    let keep_verified = genesis.head().verified(&keep_pin)?;

    // Publish recoverable secret material before any replica record exists.
    // A later adapter or config failure then leaves usable device keys,
    // recovery shares, and the offline authority rather than records without
    // keys.
    signer.write_new(signer_path)?;
    authority.write_new(authority_path)?;
    write_shares(&args.share_dir, genesis.shares(), &args.holders)?;
    eprintln!(
        "keytog: warning: keep {} offline; it holds the Town authority key and is required only for TAK-authored transitions",
        authority_path.display()
    );

    let replica_path = args.replica_path.clone();
    let adapter =
        LocalReplicaAdapter::open(&replica_path, &args.repository_did, &vault_id_text).await?;

    let index_dek = ObjectDek::generate()?;
    let index_context = ObjectContext {
        vault_id,
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: KeepIndex::object_id(1),
    };
    let index_plaintext = KeepIndexPayloadV1::encode(Vec::new())?;
    let sealed_index = seal_object(&index_plaintext, &index_dek, &index_context)?;
    let mut index_blobs = Vec::with_capacity(sealed_index.chunks().len());
    for chunk in sealed_index.chunks() {
        index_blobs.push(
            adapter
                .upload_blob(chunk, keytog_atproto::GENERIC_MIME)
                .await?,
        );
    }
    let index = KeepIndex::seal(
        &keep_pin,
        &keep_verified,
        &signing,
        1,
        genesis.epoch_key(),
        &index_dek,
        index_blobs,
    )?;

    let anchor_path = replica_path.join("anchors.jsonl");
    let castle_path = replica_path.join("castle.head.jsonl");
    let keep_head_path = replica_path.join("keep.head.jsonl");
    let keep_index_path = replica_path.join("keep.index.jsonl");

    let _anchors = FileAnchorPublisher::open(&anchor_path).await?;
    TownRepository::initialize(&adapter, &town_pin, &manifest, &town_head).await?;
    let castle_store = FileCastleHeadStore::open(&castle_path, &town_pin).await?;
    keytog_atproto::CastleRepository::initialize(
        &adapter,
        &town_pin,
        &castle_store,
        &castle_head,
        std::slice::from_ref(&cenvelope),
        std::slice::from_ref(&device_envelope),
        &[],
    )
    .await?;
    let keep_head_store = FileKeepHeadStore::open(&keep_head_path, &keep_pin).await?;
    let keep_index_store = FileKeepIndexStore::open(&keep_index_path, &keep_pin).await?;
    let mut keep_envelopes = genesis.device_envelopes().to_vec();
    keep_envelopes.push(genesis.recovery_envelope().clone());
    keytog_atproto::KeepRepository::initialize(
        &adapter,
        &keep_pin,
        &keep_head_store,
        &keep_index_store,
        genesis.head(),
        &keep_envelopes,
        &index,
    )
    .await?;

    let config = VaultConfig {
        version: VAULT_VERSION,
        vault_id: vault_id_text,
        repository_did: args.repository_did.clone(),
        pds_url: args.pds_url.clone(),
        space_did: args.space_did.clone(),
        storage: selection.storage,
        storage_fallback_reason: selection.fallback_reason.clone(),
        allow_placeholder_namespace,
        namespace: args.namespace.clone(),
        tak_did_key: tak.did_key(),
        principal_device_did_key: signing.did_key(),
        pk_recovery: encode_base64(&keep_pin.pk_recovery().to_bytes()),
        replica_path,
        anchor_path,
        castle_checkpoint_path: castle_path,
        keep_checkpoint_path: keep_head_path,
        keep_index_path,
        recovery_set_id: genesis
            .shares()
            .first()
            .map(|share| encode_base64(&share.set_id())),
        recovery_threshold: args.recovery_threshold,
        recovery_share_count: args.recovery_share_count,
        recovery_holders: args.holders.clone(),
        last_restore_drill_at: None,
        last_backup_verified_at: None,
        last_backup_manifest_path: None,
    };
    write_new_vault(vault_path, &config)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&InitReport {
            vault_id: &config.vault_id,
            repository_did: &config.repository_did,
            signer_file: &signer_path.display().to_string(),
            authority_file: &authority_path.display().to_string(),
            share_dir: &args.share_dir.display().to_string(),
            storage: config.storage.as_str(),
            storage_fallback_reason: config.storage_fallback_reason.as_deref(),
            recovery_threshold: args.recovery_threshold,
            recovery_share_count: args.recovery_share_count,
        })?
    );
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InitReport<'a> {
    vault_id: &'a str,
    repository_did: &'a str,
    signer_file: &'a str,
    authority_file: &'a str,
    share_dir: &'a str,
    storage: &'static str,
    storage_fallback_reason: Option<&'a str>,
    recovery_threshold: u8,
    recovery_share_count: u8,
}

/// The storage decision made before any key material is generated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StorageSelection {
    /// Selected placement.
    pub storage: StoragePlacement,
    /// Why Space was rejected and public was selected, when it was.
    pub fallback_reason: Option<String>,
    /// Whether the Space confidentiality caveat must be printed.
    pub confidentiality_caveat: bool,
}

/// Applies the SM-36 placement-metadata selection rules to one compatibility
/// verdict.
///
/// The selected placement is recorded in the vault for `doctor`/`status` and
/// future Space planning; zone data still uses the local replica.
///
/// Explicit `--storage public` bypasses the Space matrix. Explicit
/// `--storage space` requires `Supported` and a usable Space DID. Omitted
/// `--storage` selects Space on `Supported`, fails closed on `StaleMatrix`, and
/// falls back to public on `UnsupportedHost` with a doctor-visible reason.
pub(crate) fn select_storage(
    requested: Option<StorageArg>,
    space_did: Option<&str>,
    pds_url: &str,
    status: SpaceCompatStatus,
) -> Result<StorageSelection, CliError> {
    let space_did = space_did.map(str::trim).filter(|did| !did.is_empty());
    if let Some(did) = space_did {
        keytog_atproto::validate_repository_did(did)
            .map_err(|_| CliError::config("invalid Space DID"))?;
    }
    match (requested, status) {
        (Some(StorageArg::Public), _) => Ok(StorageSelection {
            storage: StoragePlacement::Public,
            fallback_reason: None,
            confidentiality_caveat: false,
        }),
        (Some(StorageArg::Space), SpaceCompatStatus::Supported(_)) => {
            require_space_did(space_did)?;
            Ok(space_selection())
        }
        (Some(StorageArg::Space), SpaceCompatStatus::StaleMatrix(compat)) => {
            Err(stale_matrix_error(compat, "explicit --storage space"))
        }
        (Some(StorageArg::Space), SpaceCompatStatus::UnsupportedHost) => {
            Err(unsupported_host_error(pds_url, "explicit --storage space"))
        }
        (None, SpaceCompatStatus::Supported(_)) => {
            require_space_did(space_did)?;
            Ok(space_selection())
        }
        (None, SpaceCompatStatus::StaleMatrix(compat)) => {
            Err(stale_matrix_error(compat, "the default Space placement"))
        }
        (None, SpaceCompatStatus::UnsupportedHost) => Ok(StorageSelection {
            storage: StoragePlacement::Public,
            fallback_reason: Some(format!(
                "unsupported Spaces host ({}); fell back to public storage",
                space_unsupported_reason(pds_url)
                    .unwrap_or("host does not satisfy Spaces origin policy")
            )),
            confidentiality_caveat: false,
        }),
    }
}

fn space_selection() -> StorageSelection {
    StorageSelection {
        storage: StoragePlacement::Space,
        fallback_reason: None,
        confidentiality_caveat: true,
    }
}

fn require_space_did(space_did: Option<&str>) -> Result<(), CliError> {
    if space_did.is_some() {
        Ok(())
    } else {
        // A missing required flag is `usage` (exit 1) in the frozen table.
        Err(CliError::usage(
            "Space placement metadata requires a usable --space-did; refusing to claim Space placement",
        ))
    }
}

fn stale_matrix_error(compat: SpaceCompat, context: &str) -> CliError {
    CliError::config(format!(
        "Spaces compatibility matrix is stale (branch {}, checked {}, max age {} days); refusing {context}. Pass --storage public to initialize public storage",
        compat.branch_commit,
        compat.checked_date,
        compat.max_age_seconds / 86_400
    ))
}

fn unsupported_host_error(pds_url: &str, context: &str) -> CliError {
    CliError::config(format!(
        "Spaces are not supported for this PDS ({}); refusing {context}. Pass --storage public to initialize public storage",
        space_unsupported_reason(pds_url).unwrap_or("host does not satisfy Spaces origin policy")
    ))
}

fn validate_recovery(args: &VaultInitArgs) -> Result<(), CliError> {
    if args.recovery_threshold < 2 || args.recovery_share_count < args.recovery_threshold {
        return Err(CliError::config(
            "invalid recovery threshold or share count",
        ));
    }
    if !args.holders.is_empty() && args.holders.len() != usize::from(args.recovery_share_count) {
        return Err(CliError::config(
            "holder label count must equal the recovery share count",
        ));
    }
    Ok(())
}

fn ensure_empty_or_missing(directory: &Path) -> Result<(), CliError> {
    match std::fs::read_dir(directory) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                return Err(CliError::conflict("share directory is not empty"));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(CliError::internal(format!(
            "cannot inspect share directory: {error}"
        ))),
    }
}

fn write_shares(directory: &Path, shares: &[Share], holders: &[String]) -> Result<(), CliError> {
    create_owner_only_dir(directory)?;
    write_share_files(directory, shares, holders)
}

/// Writes a new owner-only share generation below `directory` and returns it.
///
/// The generation directory is named from the share set ID and is never
/// overwritten; a second generation with the same set ID is refused.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `conflict` for an existing generation or
/// share file and `internal` for I/O failures.
pub(crate) fn write_resplit_generation(
    directory: &Path,
    shares: &[Share],
    holders: &[String],
) -> Result<std::path::PathBuf, CliError> {
    let first = shares
        .first()
        .ok_or_else(|| CliError::internal("empty recovery share set"))?;
    let generation = directory.join(format!("generation-{}", hex_set_id(first.set_id())));
    if generation.exists() {
        return Err(CliError::conflict("share generation already exists"));
    }
    create_owner_only_dir(directory)?;
    create_owner_only_dir(&generation)?;
    write_share_files(&generation, shares, holders)?;
    Ok(generation)
}

fn write_share_files(
    directory: &Path,
    shares: &[Share],
    holders: &[String],
) -> Result<(), CliError> {
    for share in shares {
        // Share participants are 1-based; holder labels are not.
        let label = holders
            .get(usize::from(share.id()).saturating_sub(1))
            .cloned()
            .unwrap_or_else(|| format!("share-{}", share.id()));
        let file = directory.join(format!("share-{}.json", share.id()));
        let encoded = share.encode();
        let share_text = Zeroizing::new(BASE64.encode(encoded.as_slice()));
        let document = ShareFile {
            version: 1,
            id: share.id(),
            set_id: encode_base64(&share.set_id()),
            threshold: share.threshold(),
            count: share.count(),
            holder: &label,
            share: share_text.as_str(),
        };
        let mut bytes = Zeroizing::new(serde_json::to_vec_pretty(&document)?);
        bytes.push(b'\n');
        write_new_owner_only(&file, bytes.as_slice(), "recovery share")?;
    }
    Ok(())
}

fn hex_set_id(id: [u8; 4]) -> String {
    format!("{:02x}{:02x}{:02x}{:02x}", id[0], id[1], id[2], id[3])
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ShareFile<'a> {
    version: u32,
    id: u8,
    set_id: String,
    threshold: u8,
    count: u8,
    holder: &'a str,
    share: &'a str,
}

fn create_owner_only_dir(directory: &Path) -> Result<(), CliError> {
    std::fs::create_dir_all(directory)
        .map_err(|error| CliError::internal(format!("cannot create share directory: {error}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).map_err(
            |error| CliError::internal(format!("cannot protect share directory: {error}")),
        )?;
    }
    Ok(())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use keytog_atproto::space::space_compat;

    const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
    const SUPPORTED: &str = "https://bsky.social";
    const UNSUPPORTED: &str = "https://example.invalid";

    fn supported() -> SpaceCompatStatus {
        SpaceCompatStatus::Supported(space_compat())
    }

    fn stale() -> SpaceCompatStatus {
        SpaceCompatStatus::StaleMatrix(space_compat())
    }

    #[test]
    fn default_supported_host_selects_space_with_the_caveat() {
        let selection = select_storage(None, Some(DID), SUPPORTED, supported()).expect("selection");
        assert_eq!(selection.storage, StoragePlacement::Space);
        assert_eq!(selection.fallback_reason, None);
        assert!(selection.confidentiality_caveat);
    }

    #[test]
    fn default_supported_host_without_a_space_did_is_usage() {
        let error = select_storage(None, None, SUPPORTED, supported()).expect_err("no DID");
        assert_eq!(error.code(), crate::error::ExitCode::Usage);
        assert!(error.message().contains("--space-did"));
    }

    #[test]
    fn default_stale_matrix_fails_closed() {
        let error = select_storage(None, Some(DID), SUPPORTED, stale()).expect_err("stale");
        assert_eq!(error.code(), crate::error::ExitCode::Config);
        assert!(error.message().contains("stale"));
        assert!(error.message().contains("--storage public"));
    }

    #[test]
    fn explicit_space_fails_on_stale_matrix_and_unsupported_host() {
        let error = select_storage(Some(StorageArg::Space), Some(DID), SUPPORTED, stale())
            .expect_err("stale");
        assert_eq!(error.code(), crate::error::ExitCode::Config);
        assert!(error.message().contains("explicit --storage space"));
        let error = select_storage(
            Some(StorageArg::Space),
            Some(DID),
            UNSUPPORTED,
            SpaceCompatStatus::UnsupportedHost,
        )
        .expect_err("unsupported");
        assert_eq!(error.code(), crate::error::ExitCode::Config);
        assert!(error.message().contains("not supported"));
    }

    #[test]
    fn default_unsupported_host_falls_back_to_public_with_a_reason() {
        let selection = select_storage(None, None, UNSUPPORTED, SpaceCompatStatus::UnsupportedHost)
            .expect("fallback");
        assert_eq!(selection.storage, StoragePlacement::Public);
        assert!(
            selection
                .fallback_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("public"))
        );
    }

    #[test]
    fn explicit_public_bypasses_the_matrix() {
        for status in [supported(), stale(), SpaceCompatStatus::UnsupportedHost] {
            let selection = select_storage(Some(StorageArg::Public), None, UNSUPPORTED, status)
                .expect("public");
            assert_eq!(selection.storage, StoragePlacement::Public);
            assert_eq!(selection.fallback_reason, None);
            assert!(!selection.confidentiality_caveat);
        }
    }

    #[test]
    fn malformed_space_dids_are_rejected_even_on_public() {
        for status in [supported(), SpaceCompatStatus::UnsupportedHost] {
            let error = select_storage(
                Some(StorageArg::Public),
                Some("not-a-did"),
                SUPPORTED,
                status,
            )
            .expect_err("malformed DID");
            assert_eq!(error.code(), crate::error::ExitCode::Config);
        }
    }

    #[test]
    fn stale_error_names_the_verification_date() {
        let error = select_storage(None, Some(DID), SUPPORTED, stale()).expect_err("stale");
        assert!(error.message().contains("fe4a2fe4"));
        assert!(error.message().contains("2026-12-02"));
        assert!(error.message().contains("30 days"));
    }
}
