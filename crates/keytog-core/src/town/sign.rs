//! Content-CID signing helpers shared by the writer and constructors.

use atproto_dasl::CidCore;
use serde_json::{Value, json};

use crate::attest;
use crate::town::bytes::Bytes;
use crate::town::model::InlineSignature;
use crate::town::timestamp::format_timestamp;
use crate::town::{SIGNATURE_TYPE, TownError};

/// A role-checked key that can sign a content CID.
pub(crate) trait CidSigner {
    /// Returns the signer's canonical `did:key`.
    fn signer_did_key(&self) -> String;

    /// Signs a raw message and returns a low-S 64-byte `r || s` signature.
    fn sign_message(&self, message: &[u8]) -> Result<[u8; 64], TownError>;
}

/// Computes a content CID from a record and explicit signature metadata.
pub(crate) fn content_cid_for_metadata(
    record: &Value,
    key: &str,
    issued_at: &str,
    repository: &str,
) -> Result<CidCore, TownError> {
    let metadata = json!({
        "$type": SIGNATURE_TYPE,
        "key": key,
        "issuedAt": issued_at,
    });
    attest::content_cid(record, &metadata, repository).map_err(TownError::from)
}

/// Computes a signature's content CID from its own metadata.
pub(crate) fn signature_content_cid(
    record: &Value,
    signature: &InlineSignature,
    repository: &str,
) -> Result<CidCore, TownError> {
    content_cid_for_metadata(record, signature.key(), signature.issued_at(), repository)
}

/// Signs `record` for `signer` at `issued_at` and returns the inline signature.
pub(crate) fn sign_record(
    record: &Value,
    signer: &impl CidSigner,
    issued_at: u64,
    repository: &str,
) -> Result<InlineSignature, TownError> {
    let did_key = signer.signer_did_key();
    let issued_at_text = format_timestamp(issued_at)?;
    let cid = content_cid_for_metadata(record, &did_key, &issued_at_text, repository)?;
    let signature = signer.sign_message(cid.to_bytes().as_slice())?;
    Ok(InlineSignature::new(
        did_key,
        issued_at_text,
        cid.to_string(),
        Bytes::new(signature.to_vec()),
    ))
}
