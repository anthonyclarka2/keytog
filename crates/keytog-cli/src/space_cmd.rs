//! Space command handlers.

use std::path::PathBuf;

use keytog_atproto::{
    CASTLE_SPACE_TYPE, DpopKey, KEEP_SPACE_TYPE, PdsAuth, PdsTimeouts, ResponseLimits, SpaceConfig,
    SpaceMember, SpacePdsAdapter, SpacePolicy,
};
use zeroize::Zeroizing;

use crate::cli::{SpaceCommand, SpaceDeleteArgs, SpaceMembersArgs, SpacePolicyArgs, ZoneArg};
use crate::commands::{consequence, print_json, require_typed_confirmation};
use crate::error::CliError;
use crate::session::VaultSession;

/// Protected OAuth inputs accepted by the Space commands.
pub struct OAuthInputs {
    pub access_token_file: Option<PathBuf>,
    pub refresh_token_file: Option<PathBuf>,
    pub dpop_key_file: Option<PathBuf>,
    pub token_endpoint: Option<String>,
    pub client_id: Option<String>,
}

const SPACE_ACCESS_CONSEQUENCE: &str =
    "Access control only. The Space host can still read the bytes.";

pub async fn run(
    session: &VaultSession,
    command: SpaceCommand,
    oauth: OAuthInputs,
    dry_run: bool,
    _yes: bool,
) -> Result<(), CliError> {
    match command {
        SpaceCommand::Create(args) => {
            let (space_type, skey, space_ref) =
                create_ref(session, args.zone, &args.space_type, args.skey.as_deref())?;
            consequence(SPACE_ACCESS_CONSEQUENCE);
            let adapter = connect(session, &space_ref, &oauth).await?;
            if dry_run {
                return print_json(&serde_json::json!({
                    "dryRun": true,
                    "spaceRef": space_ref,
                    "spaceType": space_type,
                    "policy": policy_for(args.zone),
                }));
            }
            let info = adapter
                .create_space(&space_type, Some(&skey), &policy_for(args.zone))
                .await?;
            if args.zone == ZoneArg::Castle
                && let Some(members) = &args.members
            {
                let members = parse_members(members)?;
                adapter.put_members(&members).await?;
            }
            print_json(&serde_json::json!({
                "space": info.space,
                "policy": info.policy,
            }))
        }
        SpaceCommand::Policy(args) => policy(session, &args, &oauth, dry_run).await,
        SpaceCommand::Members(args) => members(session, &args, &oauth, dry_run).await,
        SpaceCommand::Delete(args) => delete(session, &args, &oauth, dry_run).await,
    }
}

async fn policy(
    session: &VaultSession,
    args: &SpacePolicyArgs,
    oauth: &OAuthInputs,
    dry_run: bool,
) -> Result<(), CliError> {
    if args.zone != ZoneArg::Castle {
        return Err(CliError::config(
            "personalspace (Keep) has no configurable policy",
        ));
    }
    let space_ref = args
        .space_ref
        .as_deref()
        .ok_or_else(|| CliError::usage("--space-ref is required for an existing Space"))?;
    consequence(SPACE_ACCESS_CONSEQUENCE);
    let adapter = connect(session, space_ref, oauth).await?;
    let current = adapter.get_space().await?;
    if dry_run {
        return print_json(&serde_json::json!({
            "dryRun": true,
            "space": current.space,
            "policy": current.policy,
        }));
    }
    let policy = SpacePolicy::Member {
        public_read: args.public_read,
        public_write: args.public_write,
        allowed_apps: None,
        publish_policy: false,
        publish_members: false,
    };
    adapter.update_space(&policy).await?;
    print_json(&serde_json::json!({
        "space": current.space,
        "policy": policy,
    }))
}

async fn members(
    session: &VaultSession,
    args: &SpaceMembersArgs,
    oauth: &OAuthInputs,
    dry_run: bool,
) -> Result<(), CliError> {
    if args.zone != ZoneArg::Castle {
        return Err(CliError::config(
            "membership is only defined for a Castle Space",
        ));
    }
    let space_ref = args
        .space_ref
        .as_deref()
        .ok_or_else(|| CliError::usage("--space-ref is required for an existing Space"))?;
    consequence(SPACE_ACCESS_CONSEQUENCE);
    let adapter = connect(session, space_ref, oauth).await?;
    if !dry_run {
        if let Some(put) = &args.put {
            adapter.put_members(&parse_members(put)?).await?;
        }
        if let Some(remove) = &args.remove {
            let dids = remove
                .split(',')
                .map(str::trim)
                .filter(|did| !did.is_empty())
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            adapter.remove_members(&dids).await?;
        }
    }
    let members = adapter.list_members().await?;
    print_json(&serde_json::json!({ "members": members }))
}

async fn delete(
    session: &VaultSession,
    args: &SpaceDeleteArgs,
    oauth: &OAuthInputs,
    dry_run: bool,
) -> Result<(), CliError> {
    let space_ref = args
        .space_ref
        .as_deref()
        .ok_or_else(|| CliError::usage("--space-ref is required for an existing Space"))?;
    require_typed_confirmation(
        args.confirm.as_deref(),
        &format!("delete space {space_ref}"),
    )?;
    consequence(SPACE_ACCESS_CONSEQUENCE);
    let adapter = connect(session, space_ref, oauth).await?;
    if dry_run {
        let info = adapter.get_space().await?;
        return print_json(&serde_json::json!({
            "dryRun": true,
            "space": info.space,
        }));
    }
    adapter.delete_space().await?;
    print_json(&serde_json::json!({ "deleted": space_ref }))
}

fn create_ref(
    session: &VaultSession,
    zone: ZoneArg,
    space_type: &str,
    skey: Option<&str>,
) -> Result<(String, String, String), CliError> {
    let expected = match zone {
        ZoneArg::Keep => KEEP_SPACE_TYPE,
        ZoneArg::Castle => CASTLE_SPACE_TYPE,
        ZoneArg::Town => {
            return Err(CliError::usage(
                "Town stays in the public repository; it has no Space",
            ));
        }
    };
    if space_type != expected {
        return Err(CliError::config(
            "space type does not match the selected zone",
        ));
    }
    let skey = match skey {
        Some(skey) => skey.to_string(),
        None => keytog_core::keep::KeepId::generate()
            .map_err(|_| CliError::internal("operating-system entropy is unavailable"))?
            .to_text(),
    };
    let space_did = session
        .config
        .space_did
        .clone()
        .unwrap_or_else(|| session.config.repository_did.clone());
    let space_ref = format!("at://{space_did}/space/{space_type}/{skey}");
    Ok((space_type.to_string(), skey, space_ref))
}

fn policy_for(zone: ZoneArg) -> SpacePolicy {
    match zone {
        ZoneArg::Castle => SpacePolicy::castle(),
        _ => SpacePolicy::personal(),
    }
}

fn parse_members(text: &str) -> Result<Vec<SpaceMember>, CliError> {
    text.split(',')
        .map(str::trim)
        .filter(|did| !did.is_empty())
        .map(|did| SpaceMember::new(did, true, true).map_err(CliError::from))
        .collect()
}

async fn connect(
    session: &VaultSession,
    space_ref: &str,
    oauth: &OAuthInputs,
) -> Result<SpacePdsAdapter, CliError> {
    let access = read_token(oauth.access_token_file.as_deref(), "OAuth access token")?;
    let refresh = read_token(oauth.refresh_token_file.as_deref(), "OAuth refresh token")?;
    let dpop_seed = read_token(oauth.dpop_key_file.as_deref(), "DPoP key")?;
    let seed: [u8; 32] = data_encoding::BASE64
        .decode(dpop_seed.as_bytes())
        .map_err(|_| CliError::config("DPoP key is not base64"))?
        .try_into()
        .map_err(|_| CliError::config("DPoP key must be 32 bytes"))?;
    let dpop = DpopKey::from_seed(&seed)?;
    let token_endpoint = oauth
        .token_endpoint
        .clone()
        .ok_or_else(|| CliError::usage("--token-endpoint is required for a Space command"))?;
    let client_id = oauth
        .client_id
        .clone()
        .ok_or_else(|| CliError::usage("--client-id is required for a Space command"))?;
    let limits = ResponseLimits::new(8 * 1024 * 1024, 16 * 1024 * 1024, 512 * 1024 * 1024)?;
    let lock_path = session.config.replica_path.join("space.lock");
    let config = SpaceConfig::new(
        &session.config.pds_url,
        &session.config.repository_did,
        space_ref,
        PdsAuth::OAuthDpop {
            client_id,
            token_endpoint,
            dpop_key: dpop,
            initial_access_token: access,
            initial_refresh_token: refresh,
            as_nonce: None,
            pds_nonce: None,
        },
        lock_path,
        limits,
    )?
    .with_vault_id(&session.config.vault_id)?
    .with_timeouts(PdsTimeouts::default());
    Ok(SpacePdsAdapter::connect(config).await?)
}

fn read_token(path: Option<&std::path::Path>, label: &str) -> Result<Zeroizing<String>, CliError> {
    let path =
        path.ok_or_else(|| CliError::usage(format!("a protected {label} file is required")))?;
    crate::vault::read_secret_text(path, label)
}
