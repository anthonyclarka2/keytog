//! Space command handlers.

use std::path::PathBuf;

use keytog_atproto::{
    CASTLE_SPACE_TYPE, DpopKey, KEEP_SPACE_TYPE, OAuthSessionStore, PdsAuth, PdsTimeouts,
    ResponseLimits, SpaceConfig, SpaceMember, SpacePdsAdapter, SpacePolicy, StorageError,
    validate_collection, validate_repository_did, validate_rkey,
};
use zeroize::Zeroizing;

use crate::cli::{
    SpaceCommand, SpaceCreateArgs, SpaceDeleteArgs, SpaceMembersArgs, SpacePolicyArgs, ZoneArg,
};
use crate::commands::{consequence, print_json, require_typed_confirmation};
use crate::error::CliError;
use crate::session::VaultSession;

/// Protected OAuth inputs accepted by the Space commands.
pub struct OAuthInputs {
    pub ca: Option<keytog_atproto::CaTrust>,
    pub access_token_file: Option<PathBuf>,
    pub refresh_token_file: Option<PathBuf>,
    pub dpop_key_file: Option<PathBuf>,
    pub token_endpoint: Option<String>,
    pub issuer: Option<String>,
    pub space_authority: Option<String>,
    pub session_store: Option<PathBuf>,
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
            let target = create_target(session, &args)?;
            let CreateTarget {
                space_type,
                skey,
                space_ref,
                members,
            } = target;
            consequence(SPACE_ACCESS_CONSEQUENCE);
            let adapter = connect(session, &space_ref, &oauth, dry_run).await?;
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
            if let Some(members) = members
                && let Err(error) = adapter.put_members(&members).await
            {
                return Err(partial_create_error(&space_ref, args.zone, error));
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
    validate_space_ref(session, args.zone, space_ref)?;
    consequence(SPACE_ACCESS_CONSEQUENCE);
    let adapter = connect(session, space_ref, oauth, dry_run).await?;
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
    validate_space_ref(session, args.zone, space_ref)?;
    consequence(SPACE_ACCESS_CONSEQUENCE);
    let adapter = connect(session, space_ref, oauth, dry_run).await?;
    let put = args
        .put
        .as_deref()
        .map(parse_members)
        .transpose()?
        .filter(|members| !members.is_empty());
    if args.put.is_some() && put.is_none() {
        return Err(CliError::usage("member list is empty"));
    }
    let remove = args
        .remove
        .as_deref()
        .map(|remove| {
            remove
                .split(',')
                .map(str::trim)
                .filter(|did| !did.is_empty())
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        })
        .filter(|dids| !dids.is_empty());
    if args.remove.is_some() && remove.is_none() {
        return Err(CliError::usage("member removal list is empty"));
    }
    if let Some(remove) = &remove {
        for did in remove {
            validate_repository_did(did).map_err(CliError::from)?;
        }
    }
    if !dry_run {
        if let Some(put) = &put {
            adapter.put_members(put).await?;
        }
        if let Some(remove) = &remove {
            adapter.remove_members(remove).await?;
        }
    }
    let members = adapter.list_members().await?;
    print_json(&serde_json::json!({ "members": members, "dryRun": dry_run }))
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
    validate_space_ref(session, args.zone, space_ref)?;
    require_typed_confirmation(
        args.confirm.as_deref(),
        &format!("delete space {space_ref}"),
    )?;
    consequence(SPACE_ACCESS_CONSEQUENCE);
    let adapter = connect(session, space_ref, oauth, dry_run).await?;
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

struct CreateTarget {
    space_type: String,
    skey: String,
    space_ref: String,
    members: Option<Vec<SpaceMember>>,
}

fn create_target(session: &VaultSession, args: &SpaceCreateArgs) -> Result<CreateTarget, CliError> {
    let expected = expected_space_type(args.zone)?;
    if args.space_type != expected {
        return Err(CliError::config(
            "space type does not match the selected zone",
        ));
    }
    let authority = expected_space_authority(session);
    let members = match &args.members {
        Some(_) if args.zone == ZoneArg::Keep => {
            return Err(CliError::config("personalspace has no member list"));
        }
        Some(text) => {
            let members = parse_members(text)?;
            if members.is_empty() {
                return Err(CliError::usage("member list is empty"));
            }
            Some(members)
        }
        None => None,
    };
    let (skey, space_ref) = if let Some(value) = &args.space_ref {
        let parsed = parse_space_ref(value)?;
        if parsed.space_type != expected {
            return Err(CliError::config(
                "space type does not match the selected zone",
            ));
        }
        if parsed.did != authority {
            return Err(CliError::config("space authority does not match the vault"));
        }
        if let Some(requested) = &args.skey
            && requested != parsed.skey
        {
            return Err(CliError::config("space key does not match --space-ref"));
        }
        (
            parsed.skey.to_string(),
            canonical_space_ref(parsed.did, parsed.space_type, parsed.skey),
        )
    } else {
        let skey = match &args.skey {
            Some(skey) => {
                validate_rkey(skey).map_err(|_| CliError::config("invalid space key"))?;
                skey.clone()
            }
            None => keytog_core::keep::KeepId::generate()
                .map_err(|_| CliError::internal("operating-system entropy is unavailable"))?
                .to_text(),
        };
        let space_ref = canonical_space_ref(authority, expected, &skey);
        (skey, space_ref)
    };
    Ok(CreateTarget {
        space_type: expected.to_string(),
        skey,
        space_ref,
        members,
    })
}

struct ParsedSpaceRef<'a> {
    did: &'a str,
    space_type: &'a str,
    skey: &'a str,
}

fn parse_space_ref(value: &str) -> Result<ParsedSpaceRef<'_>, CliError> {
    let path = value
        .strip_prefix("at://")
        .ok_or_else(|| CliError::config("invalid space reference"))?;
    let mut parts = path.split('/');
    let did = parts
        .next()
        .filter(|part| !part.is_empty())
        .ok_or_else(|| CliError::config("invalid space reference"))?;
    let kind = parts
        .next()
        .ok_or_else(|| CliError::config("invalid space reference"))?;
    let space_type = parts
        .next()
        .ok_or_else(|| CliError::config("invalid space reference"))?;
    let skey = parts
        .next()
        .ok_or_else(|| CliError::config("invalid space reference"))?;
    if kind != "space" || parts.next().is_some() {
        return Err(CliError::config("invalid space reference"));
    }
    validate_repository_did(did).map_err(|_| CliError::config("invalid space DID"))?;
    validate_collection(space_type).map_err(|_| CliError::config("invalid space type"))?;
    validate_rkey(skey).map_err(|_| CliError::config("invalid space key"))?;
    Ok(ParsedSpaceRef {
        did,
        space_type,
        skey,
    })
}

fn validate_space_ref(session: &VaultSession, zone: ZoneArg, value: &str) -> Result<(), CliError> {
    let parsed = parse_space_ref(value)?;
    if parsed.space_type != expected_space_type(zone)? {
        return Err(CliError::config(
            "space type does not match the selected zone",
        ));
    }
    if parsed.did != expected_space_authority(session) {
        return Err(CliError::config("space authority does not match the vault"));
    }
    Ok(())
}

fn expected_space_type(zone: ZoneArg) -> Result<&'static str, CliError> {
    match zone {
        ZoneArg::Keep => Ok(KEEP_SPACE_TYPE),
        ZoneArg::Castle => Ok(CASTLE_SPACE_TYPE),
        ZoneArg::Town => Err(CliError::usage(
            "Town stays in the public repository; it has no Space",
        )),
    }
}

fn expected_space_authority(session: &VaultSession) -> &str {
    session
        .config
        .space_did
        .as_deref()
        .unwrap_or(&session.config.repository_did)
}

fn canonical_space_ref(did: &str, space_type: &str, skey: &str) -> String {
    format!("at://{did}/space/{space_type}/{skey}")
}

fn partial_create_error(
    space_ref: &str,
    zone: ZoneArg,
    error: keytog_atproto::StorageError,
) -> CliError {
    let cli = CliError::from(error);
    let code = cli.code();
    CliError::new(
        code,
        format!(
            "space {space_ref} was created but initial members were not applied: {cli}; delete the Space with `keytog space delete --zone {} --space-ref {space_ref}`",
            zone_name(zone)
        ),
    )
}

const fn zone_name(zone: ZoneArg) -> &'static str {
    match zone {
        ZoneArg::Town => "town",
        ZoneArg::Castle => "castle",
        ZoneArg::Keep => "keep",
    }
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
    dry_run: bool,
) -> Result<SpacePdsAdapter, CliError> {
    let session_store = oauth.session_store.clone().map(OAuthSessionStore::new);
    let (auth, store) = match &session_store {
        Some(store) => match store.load().await {
            Ok(record) => {
                record.validate_for(
                    &session.config.repository_did,
                    oauth.issuer.as_deref(),
                    oauth.client_id.as_deref(),
                    oauth.token_endpoint.as_deref(),
                )?;
                (record.into_auth(read_dpop(oauth)?), Some(store.clone()))
            }
            Err(StorageError::NotFound) => {
                let file = read_file_auth(oauth)?;
                let dpop = read_dpop(oauth)?;
                (file.into_auth(dpop), Some(store.clone()))
            }
            Err(error) => return Err(error.into()),
        },
        None => {
            let file = read_file_auth(oauth)?;
            let dpop = read_dpop(oauth)?;
            (file.into_auth(dpop), None)
        }
    };
    let space_authority = oauth
        .space_authority
        .clone()
        .ok_or_else(|| CliError::usage("--space-authority is required for a Space command"))?;
    let limits = ResponseLimits::new(8 * 1024 * 1024, 16 * 1024 * 1024, 512 * 1024 * 1024)?;
    let lock_path = session.config.replica_path.join("space.lock");
    let mut config = SpaceConfig::new(
        &session.config.pds_url,
        &space_authority,
        &session.config.repository_did,
        space_ref,
        auth,
        lock_path,
        limits,
    )?
    .with_vault_id(&session.config.vault_id)?
    .with_timeouts(PdsTimeouts::default())
    .with_session_store(if dry_run { None } else { store });
    if let Some(ca) = &oauth.ca {
        config = config.with_ca_trust(ca.clone());
    }
    Ok(SpacePdsAdapter::connect(config).await?)
}

fn read_dpop(oauth: &OAuthInputs) -> Result<DpopKey, CliError> {
    let dpop_seed = read_token(oauth.dpop_key_file.as_deref(), "DPoP key")?;
    let decoded = Zeroizing::new(
        data_encoding::BASE64
            .decode(dpop_seed.as_bytes())
            .map_err(|_| CliError::config("DPoP key is not base64"))?,
    );
    if decoded.len() != 32 {
        return Err(CliError::config("DPoP key must be 32 bytes"));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&decoded);
    Ok(DpopKey::from_seed(&seed)?)
}

struct FileAuth {
    access: Zeroizing<String>,
    refresh: Zeroizing<String>,
    token_endpoint: String,
    issuer: String,
    client_id: String,
}

impl FileAuth {
    fn into_auth(self, dpop: DpopKey) -> PdsAuth {
        PdsAuth::OAuthDpop {
            issuer: self.issuer,
            client_id: self.client_id,
            token_endpoint: self.token_endpoint,
            dpop_key: dpop,
            initial_access_token: self.access,
            initial_refresh_token: self.refresh,
            as_nonce: None,
            pds_nonce: None,
        }
    }
}

fn read_file_auth(oauth: &OAuthInputs) -> Result<FileAuth, CliError> {
    let access = read_token(oauth.access_token_file.as_deref(), "OAuth access token")?;
    let refresh = read_token(oauth.refresh_token_file.as_deref(), "OAuth refresh token")?;
    let token_endpoint = oauth
        .token_endpoint
        .clone()
        .ok_or_else(|| CliError::usage("--token-endpoint is required for a Space command"))?;
    let issuer = oauth
        .issuer
        .clone()
        .ok_or_else(|| CliError::usage("--issuer is required for a Space command"))?;
    let client_id = oauth
        .client_id
        .clone()
        .ok_or_else(|| CliError::usage("--client-id is required for a Space command"))?;
    Ok(FileAuth {
        access,
        refresh,
        token_endpoint,
        issuer,
        client_id,
    })
}

fn read_token(path: Option<&std::path::Path>, label: &str) -> Result<Zeroizing<String>, CliError> {
    let path =
        path.ok_or_else(|| CliError::usage(format!("a protected {label} file is required")))?;
    crate::vault::read_secret_text(path, label)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keytog_atproto::StorageError;

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

    #[test]
    fn space_ref_requires_the_exact_space_shape() {
        let valid = format!("at://{REPOSITORY}/space/dev.keytog.keepSpace/self");
        let parsed = parse_space_ref(&valid).expect("valid ref");
        assert_eq!(parsed.did, REPOSITORY);
        assert_eq!(parsed.space_type, KEEP_SPACE_TYPE);
        assert_eq!(parsed.skey, "self");

        for invalid in [
            format!("{REPOSITORY}/space/dev.keytog.keepSpace/self"),
            format!("at://{REPOSITORY}/repo/dev.keytog.keepSpace/self"),
            format!("at://{REPOSITORY}/space/dev.keytog.keepSpace"),
            format!("at://{REPOSITORY}/space/dev.keytog.keepSpace/self/extra"),
            "at://not-a-did/space/dev.keytog.keepSpace/self".to_string(),
        ] {
            assert!(
                parse_space_ref(&invalid).is_err(),
                "{invalid} must be rejected"
            );
        }
    }

    #[test]
    fn zone_binding_rejects_town_without_a_space_type() {
        assert_eq!(
            expected_space_type(ZoneArg::Keep).expect("keep"),
            KEEP_SPACE_TYPE
        );
        assert_eq!(
            expected_space_type(ZoneArg::Castle).expect("castle"),
            CASTLE_SPACE_TYPE
        );
        let error = expected_space_type(ZoneArg::Town).expect_err("town has no Space");
        assert_eq!(error.code(), crate::error::ExitCode::Usage);
    }

    #[test]
    fn partial_create_error_preserves_code_and_names_the_space() {
        let reference = format!("at://{REPOSITORY}/space/dev.keytog.castleSpace/self");
        let error = partial_create_error(
            &reference,
            ZoneArg::Castle,
            StorageError::Config("member write failed"),
        );
        assert_eq!(error.code(), crate::error::ExitCode::Config);
        assert!(error.message().contains("was created"));
        assert!(error.message().contains(&reference));
        assert!(error.message().contains("--zone castle"));
    }
}
