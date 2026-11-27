//! New-device enrollment request creation.
//!
//! The command runs on the new device. It generates a version-2 signer with a
//! fresh device signing/wrap key and writes a public, self-signed enrollment
//! request bound to the current zone head supplied by the enrolling device.

use std::path::Path;

use keytog_core::castle::{CastleId, Puk};
use keytog_core::enrollment::{
    DeviceEnrollment, EnrollmentBinding, EnrollmentRequest, EnrollmentZone, NewMemberRequest,
};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::cli::VaultEnrollArgs;
use crate::error::CliError;
use crate::signer::{SIGNER_VERSION, SignerFile};
use crate::vault::{
    VaultConfig, preflight_new_owner_only, read_owner_only_bounded, write_new_owner_only,
};

/// Maximum enrollment request size accepted from disk.
pub const ENROLLMENT_FILE_LIMIT: usize = 16 * 1024;

/// Reads and parses one owner-only enrollment request.
///
/// Signature and head binding are checked by the caller against its current
/// signed head.
///
/// # Errors
///
/// Returns [`CliError`] for an unsafe or oversize file, malformed JSON, or an
/// unknown field.
pub fn read_enrollment(path: &Path) -> Result<DeviceEnrollment, CliError> {
    let bytes = read_owner_only_bounded(path, "enrollment request", ENROLLMENT_FILE_LIMIT)?;
    serde_json::from_slice(bytes.as_slice())
        .map_err(|_| CliError::config("malformed enrollment request"))
}

/// Verifies an enrollment request against the enrolling device's current head.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `verification` for a field mismatch or
/// invalid self-signature.
pub fn verify_enrollment(
    enrollment: &DeviceEnrollment,
    binding: &EnrollmentBinding<'_>,
) -> Result<(), CliError> {
    enrollment
        .verify(binding)
        .map_err(|error| CliError::verification(format!("invalid enrollment request: {error}")))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EnrollReport<'a> {
    zone: &'static str,
    new_member: bool,
    device_id: &'a str,
    head_cid: &'a str,
    head_seq: u64,
    signer_file: &'a str,
    request_file: &'a str,
    castle_member_id: &'a str,
    castle_device_id: &'a str,
    keep_device_id: &'a str,
}

/// Generates or reuses a device signer and writes one enrollment request.
///
/// An existing version-2 signer is reused for a second zone, provided the
/// requested member/device identifiers match it. No private seed is printed or
/// placed in the request.
pub fn create(
    config: &VaultConfig,
    signer_path: &Path,
    args: &VaultEnrollArgs,
) -> Result<(), CliError> {
    let zone = match args.zone {
        crate::cli::ZoneArg::Castle => EnrollmentZone::Castle,
        crate::cli::ZoneArg::Keep => EnrollmentZone::Keep,
        crate::cli::ZoneArg::Town => {
            return Err(CliError::config(
                "device enrollment is supported for Castle and Keep only",
            ));
        }
    };
    if args.new_member && zone != EnrollmentZone::Castle {
        return Err(CliError::config(
            "--new-member is supported for Castle enrollment only",
        ));
    }
    if args.new_member && args.head_epoch.is_none() {
        return Err(CliError::config(
            "--new-member requires the current Castle --head-epoch",
        ));
    }
    if !args.new_member && args.head_epoch.is_some() {
        return Err(CliError::config(
            "--head-epoch is accepted only with --new-member",
        ));
    }
    if signer_path == args.request_out {
        return Err(CliError::config(
            "signer and enrollment request must be different paths",
        ));
    }
    preflight_new_owner_only(&args.request_out, "enrollment request")?;

    let (signer, write_signer) = if signer_path.exists() {
        let signer = SignerFile::read(signer_path)?;
        if signer.version != SIGNER_VERSION {
            return Err(CliError::config(
                "device enrollment requires a version 2 signer file",
            ));
        }
        (signer, false)
    } else {
        preflight_new_owner_only(signer_path, "signer file")?;
        (SignerFile::generate()?, true)
    };

    match zone {
        EnrollmentZone::Castle => {
            if args.member.is_none() {
                return Err(CliError::config(
                    "Castle device enrollment requires --member",
                ));
            }
        }
        EnrollmentZone::Keep => {
            if args.member.is_some() {
                return Err(CliError::config(
                    "Keep device enrollment does not accept --member",
                ));
            }
        }
    }
    if !write_signer {
        match zone {
            EnrollmentZone::Castle => {
                if signer.castle_member_id != args.member.as_deref().unwrap_or_default()
                    || signer.castle_device_id != args.device
                {
                    return Err(CliError::config(
                        "enrollment member or device does not match the existing signer",
                    ));
                }
            }
            EnrollmentZone::Keep => {
                if signer.keep_device_id != args.device {
                    return Err(CliError::config(
                        "enrollment device does not match the existing signer",
                    ));
                }
            }
        }
    }

    let signing = signer.device_signing()?;
    let wrap = signer.device_wrap()?;
    let base = EnrollmentRequest {
        vault_id: &config.vault_id,
        zone,
        member_id: args.member.as_deref(),
        device_id: &args.device,
        wrap_key: &wrap.public_key(),
        head_cid: &args.head_cid,
        head_seq: args.head_seq,
    };
    let enrollment = if args.new_member {
        let puk = Puk::generate()
            .map_err(|_| CliError::internal("operating-system entropy is unavailable"))?;
        let puk_id = CastleId::generate()
            .map_err(|_| CliError::internal("operating-system entropy is unavailable"))?;
        let epoch = args
            .head_epoch
            .ok_or_else(|| CliError::config("--new-member requires --head-epoch"))?;
        DeviceEnrollment::sign_new_member(
            NewMemberRequest {
                enrollment: base,
                repository_did: &config.repository_did,
                epoch,
                puk_id,
                puk: &puk,
            },
            &signing,
        )
    } else {
        DeviceEnrollment::sign(base, &signing)
    }
    .map_err(|error| CliError::config(format!("cannot create enrollment request: {error}")))?;
    let mut request_bytes = Zeroizing::new(serde_json::to_vec_pretty(&enrollment)?);
    request_bytes.push(b'\n');
    if request_bytes.len() > ENROLLMENT_FILE_LIMIT {
        return Err(CliError::new(
            crate::error::ExitCode::ResourceLimit,
            "enrollment request exceeds the write limit",
        ));
    }

    let mut signer = signer;
    if write_signer {
        match zone {
            EnrollmentZone::Castle => {
                signer.castle_member_id = args
                    .member
                    .clone()
                    .ok_or_else(|| CliError::config("Castle enrollment requires --member"))?;
                signer.castle_device_id = args.device.clone();
                // A device may enroll in both zones; the canonical identifier
                // format is shared, so reuse the chosen device ID for Keep.
                signer.keep_device_id = args.device.clone();
            }
            EnrollmentZone::Keep => {
                signer.keep_device_id = args.device.clone();
            }
        }
        signer.write_new(signer_path)?;
    }
    write_new_owner_only(
        &args.request_out,
        request_bytes.as_slice(),
        "enrollment request",
    )?;

    println!(
        "{}",
        serde_json::to_string_pretty(&EnrollReport {
            zone: zone.as_str(),
            new_member: args.new_member,
            device_id: &args.device,
            head_cid: &args.head_cid,
            head_seq: args.head_seq,
            signer_file: &signer_path.display().to_string(),
            request_file: &args.request_out.display().to_string(),
            castle_member_id: &signer.castle_member_id,
            castle_device_id: &signer.castle_device_id,
            keep_device_id: &signer.keep_device_id,
        })?
    );
    Ok(())
}
