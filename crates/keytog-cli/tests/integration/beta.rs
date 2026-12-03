//! Beta enrollment commands through the installed CLI entry point.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use serde_json::Value;

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";

#[test]
fn beta_initializes_a_fresh_authority_and_writes_a_signed_request_without_alpha_config() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("authority");
    let owner = directory.path().join("owner.json");
    let device = directory.path().join("device.json");
    let request = directory.path().join("request.json");

    let generated = json_output(&run(&["beta", "keygen", "--out", path(&owner)]));
    assert_eq!(
        fs::metadata(&owner).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let initialized = json_output(&run(&[
        "beta",
        "init",
        "--state-dir",
        path(&root),
        "--owner",
        DID,
        "--signer-file",
        path(&owner),
    ]));
    assert_eq!(initialized["device"], generated["device"]);
    assert_eq!(initialized["revision"], 1);
    let vault = initialized["vaultId"].as_str().unwrap();
    assert!(!vault.is_empty());

    let repeat = run(&[
        "beta",
        "init",
        "--state-dir",
        path(&root),
        "--owner",
        DID,
        "--signer-file",
        path(&owner),
    ]);
    assert_eq!(repeat.status.code(), Some(5));
    let generated_device = json_output(&run(&["beta", "keygen", "--out", path(&device)]));
    let command = [
        "beta",
        "request",
        "--vault-id",
        vault,
        "--account",
        DID,
        "--revision",
        "1",
        "--signer-file",
        path(&device),
        "--out",
        path(&request),
    ];
    let created = json_output(&run(&command));
    assert_eq!(created["device"], generated_device["device"]);
    let signed: BetaDeviceEnrollment =
        serde_json::from_slice(&fs::read(&request).unwrap()).unwrap();
    signed.verify().unwrap();
    assert_eq!(signed.vault_id(), vault);
    assert_eq!(signed.revision().unwrap(), 1);
    assert_eq!(signed.account(), DID);
    assert_eq!(run(&command).status.code(), Some(5));
}

fn path(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_keytog"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn json_output(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[tokio::test]
async fn beta_serve_accepts_the_selected_device_through_the_https_callback() {
    use std::io::{BufRead, BufReader};
    use std::process::Child;
    use std::time::Duration;

    use serde_json::json;
    use wiremock::matchers::{method, path as http_path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct Process(Child);
    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    const MEMBER: &str = "did:plc:zyxwvutsrqponmlkjihgfedc";
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("authority");
    let owner = dir.path().join("owner.json");
    let device = dir.path().join("device.json");
    let request = dir.path().join("request.json");
    json_output(&run(&["beta", "keygen", "--out", path(&owner)]));
    let initialized = json_output(&run(&[
        "beta",
        "init",
        "--state-dir",
        path(&state),
        "--owner",
        DID,
        "--signer-file",
        path(&owner),
    ]));
    let vault = initialized["vaultId"].as_str().unwrap();
    let generated = json_output(&run(&["beta", "keygen", "--out", path(&device)]));
    let device_did = generated["device"].as_str().unwrap();
    json_output(&run(&[
        "beta",
        "request",
        "--vault-id",
        vault,
        "--account",
        MEMBER,
        "--revision",
        "1",
        "--signer-file",
        path(&device),
        "--out",
        path(&request),
    ]));

    let plc = MockServer::start().await;
    let issuer = MockServer::start().await;
    let upstream = issuer.uri();
    let routes = [
        (
            &plc,
            "GET",
            format!("/{MEMBER}"),
            json!({"id": MEMBER, "service": [{
                "id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": upstream
            }]}),
        ),
        (
            &issuer,
            "GET",
            "/.well-known/oauth-protected-resource".into(),
            json!({"resource": upstream, "authorization_servers": [upstream]}),
        ),
        (
            &issuer,
            "GET",
            "/.well-known/oauth-authorization-server".into(),
            json!({
                "issuer": upstream,
                "authorization_endpoint": format!("{upstream}/authorize"),
                "pushed_authorization_request_endpoint": format!("{upstream}/oauth/par"),
                "token_endpoint": format!("{upstream}/token"),
            }),
        ),
        (
            &issuer,
            "POST",
            "/oauth/par".into(),
            json!({"request_uri": "urn:ietf:params:oauth:request_uri:fixture"}),
        ),
        (
            &issuer,
            "POST",
            "/token".into(),
            json!({
                "token_type": "DPoP", "access_token": "fixture", "sub": MEMBER, "scope": "atproto"
            }),
        ),
    ];
    for (server, verb, route, body) in routes {
        Mock::given(method(verb))
            .and(http_path(route))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(body)
                    .insert_header("DPoP-Nonce", "fixture-nonce"),
            )
            .expect(1)
            .mount(server)
            .await;
    }

    let pki = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    fs::write(&cert, pki.cert.pem()).unwrap();
    fs::write(&key, pki.key_pair.serialize_pem()).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let origin = format!("https://localhost:{}", addr.port());
    drop(socket);

    let mut child = Process(
        Command::new(env!("CARGO_BIN_EXE_keytog"))
            .args([
                "beta",
                "serve",
                "--state-dir",
                path(&state),
                "--owner",
                DID,
                "--vault-id",
                vault,
                "--listen",
                &addr.to_string(),
                "--origin",
                &origin,
                "--cert-file",
                path(&cert),
                "--tls-key-file",
                path(&key),
                "--plc-directory",
                &plc.uri(),
                "--pds",
                &upstream,
                "--issuer",
                &upstream,
                "--client-id",
                "https://keytog.example/client.json",
                "--signer-file",
                path(&owner),
                "--approve-account",
                MEMBER,
                "--approve-device",
                device_did,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let output = BufReader::new(child.0.stdout.take().unwrap());
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in output.lines() {
            if send.send(line).is_err() {
                break;
            }
        }
    });
    let ready: Value = serde_json::from_str(
        &receive
            .recv_timeout(Duration::from_secs(10))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ready["status"], "ready");
    assert_eq!(ready["enrollmentUrl"], format!("{origin}/enrollment"));

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .add_root_certificate(reqwest::Certificate::from_der(pki.cert.der()).unwrap())
        .build()
        .unwrap();
    let begin = client
        .post(format!("{origin}/enrollment/begin"))
        .header("Origin", &origin)
        .header("Content-Type", "application/json")
        .body(fs::read(&request).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(begin.status(), 200);
    let cookie = begin.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let requests = issuer.received_requests().await.unwrap();
    let par = requests
        .iter()
        .find(|request| request.url.path() == "/oauth/par")
        .unwrap();
    let mut form = reqwest::Url::parse("https://fixture.example").unwrap();
    form.set_query(Some(std::str::from_utf8(&par.body).unwrap()));
    let par_state = form
        .query_pairs()
        .find(|(key, _)| key == "state")
        .unwrap()
        .1;
    let mut callback = reqwest::Url::parse(&format!("{origin}/enrollment/callback")).unwrap();
    callback
        .query_pairs_mut()
        .append_pair("state", &par_state)
        .append_pair("iss", &upstream)
        .append_pair("code", "fixture-code");
    let completed = client
        .get(callback)
        .header("Cookie", cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(completed.status(), 202);

    let approved: Value = serde_json::from_str(
        &receive
            .recv_timeout(Duration::from_secs(10))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        approved,
        json!({"status": "approved", "account": MEMBER, "device": device_did, "revision": 2})
    );
    drop(child);
    let state = keytog_atproto::beta_access_store::AccessStore::open(&state, DID, vault)
        .await
        .unwrap();
    let snapshot = state.current().await.unwrap();
    assert!(snapshot.device_key(device_did).is_some());
    assert!(!snapshot.policy().allows(
        MEMBER,
        device_did,
        keytog_core::beta_access::Permission::Read(keytog_core::beta_access::Zone::RestrictedTown),
    ));

    assert_ciphertext_cutover(
        &state,
        &dir.path().join("replica"),
        vault,
        MEMBER,
        &owner,
        &device,
    )
    .await;
}

async fn assert_ciphertext_cutover(
    authority: &keytog_atproto::beta_access_store::AccessStore,
    root: &Path,
    vault_text: &str,
    member: &str,
    owner_file: &Path,
    member_file: &Path,
) {
    use keytog_atproto::beta_access_store::PolicyChange;
    use keytog_atproto::beta_content::{ContentError, LocalDevice, ProtectedContent};
    use keytog_atproto::local::LocalReplicaAdapter;
    use keytog_core::beta_access::{Admission, Revocation};
    use keytog_core::beta_item::{ItemAudience, ItemContext, ProtectedItem};
    use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
    use keytog_core::container::ObjectId;
    use keytog_core::town::vault_id_from_string;
    use zeroize::Zeroizing;

    fn keys(path: &Path) -> (DeviceSigningKey, DeviceWrapKey) {
        let bytes = Zeroizing::new(fs::read(path).unwrap());
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Seeds {
            signing_seed: Zeroizing<String>,
            wrap_seed: Zeroizing<String>,
        }
        let file: Seeds = serde_json::from_slice(&bytes).unwrap();
        let signing = Zeroizing::new(
            data_encoding::BASE64
                .decode(file.signing_seed.as_bytes())
                .unwrap(),
        );
        let wrapping = Zeroizing::new(
            data_encoding::BASE64
                .decode(file.wrap_seed.as_bytes())
                .unwrap(),
        );
        (
            DeviceSigningKey::from_seed(signing.as_slice().try_into().unwrap()).unwrap(),
            DeviceWrapKey::from_seed(wrapping.as_slice().try_into().unwrap()),
        )
    }

    let (owner_sign, owner_wrap) = keys(owner_file);
    let (member_sign, member_wrap) = keys(member_file);
    let owner = LocalDevice {
        account: DID,
        signer: &owner_sign,
        wrapping: &owner_wrap,
    };
    let reader = LocalDevice {
        account: member,
        signer: &member_sign,
        wrapping: &member_wrap,
    };
    let replica = LocalReplicaAdapter::open(root, DID, vault_text)
        .await
        .unwrap();
    let content = ProtectedContent::new(authority, &replica).unwrap();
    let vault = vault_id_from_string(vault_text).unwrap();
    let mut revision = authority.current().await.unwrap().revision();
    revision = content
        .edit_policy(revision, &owner, PolicyChange::AppointPublisher(DID))
        .await
        .unwrap();
    let town = ObjectId::new([1; 16]);
    let castle = ObjectId::new([2; 16]);
    let keep = ObjectId::new([3; 16]);
    for (object, audience) in [
        (town, ItemAudience::RestrictedTown),
        (
            castle,
            ItemAudience::CastleAccounts(vec![member.to_owned()]),
        ),
        (keep, ItemAudience::Keep),
    ] {
        let context = ItemContext::new(vault, object, 1, audience.clone()).unwrap();
        let recipients = authority
            .current()
            .await
            .unwrap()
            .protected_device_recipients(&audience)
            .unwrap();
        let (manifest, sealed) =
            ProtectedItem::seal(&context, b"secret", &owner_sign, &recipients).unwrap();
        revision = content
            .publish(revision, &owner, &manifest, sealed.chunks())
            .await
            .unwrap();
    }
    assert!(matches!(
        content.deliver(&reader, town).await,
        Err(ContentError::Denied)
    ));
    revision = content
        .edit_policy(
            revision,
            &owner,
            PolicyChange::IssueAdmission {
                account: member,
                admission: Admission::Castle,
            },
        )
        .await
        .unwrap();
    let current = authority.current().await.unwrap();
    let keep_set = current
        .protected_device_recipients(&ItemAudience::Keep)
        .unwrap();
    assert_eq!(
        keep_set.keys().map(String::as_str).collect::<Vec<_>>(),
        [owner_sign.did_key()]
    );
    assert!(matches!(
        content.deliver(&reader, keep).await,
        Err(ContentError::Denied)
    ));
    let old_town = content.deliver(&reader, town).await.unwrap();
    let old_castle = content.deliver(&reader, castle).await.unwrap();
    let old_keep = content.deliver(&owner, keep).await.unwrap();
    revision = content
        .edit_policy(
            revision,
            &owner,
            PolicyChange::BeginRevocation {
                account: member,
                kind: Revocation::Account,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        content.deliver(&owner, town).await,
        Err(ContentError::Denied)
    ));
    assert!(content.deliver(&owner, keep).await.is_ok());

    let missing = root.join("blobs").join(&old_castle.blob_cids()[0]);
    let saved = root.join("stashed");
    fs::rename(&missing, &saved).unwrap();
    assert!(
        content
            .finish_revocation(revision, &owner, member, Revocation::Account)
            .await
            .is_err()
    );
    let still_fenced = authority.current().await.unwrap();
    assert_eq!(still_fenced.revision(), revision);
    assert!(still_fenced.policy().pending_revocation().is_some());
    fs::rename(saved, missing).unwrap();

    content
        .finish_revocation(revision, &owner, member, Revocation::Account)
        .await
        .unwrap();
    assert!(
        authority
            .current()
            .await
            .unwrap()
            .policy()
            .pending_revocation()
            .is_none()
    );
    let new_town = content.deliver(&owner, town).await.unwrap();
    let new_castle = content.deliver(&owner, castle).await.unwrap();
    assert_ne!(new_town.blob_cids(), old_town.blob_cids());
    assert_ne!(new_castle.blob_cids(), old_castle.blob_cids());
    assert_eq!(
        old_keep.blob_cids(),
        content.deliver(&owner, keep).await.unwrap().blob_cids()
    );
    assert_eq!(&*new_castle.open(&owner).unwrap(), b"secret");
    assert!(matches!(
        content.deliver(&reader, castle).await,
        Err(ContentError::Denied)
    ));
    assert!(matches!(
        content.deliver(&reader, town).await,
        Err(ContentError::Denied)
    ));
    assert_eq!(&*old_castle.open(&reader).unwrap(), b"secret");
}

#[test]
fn beta_content_publishes_reads_and_recovers_a_keep_item() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("authority");
    let replica = dir.path().join("ciphertext");
    let owner = dir.path().join("owner.json");
    let input = dir.path().join("input");
    let output = dir.path().join("output");
    let shares = dir.path().join("shares");
    fs::write(&input, b"recovery fixture").unwrap();
    fs::set_permissions(&input, fs::Permissions::from_mode(0o600)).unwrap();
    json_output(&run(&["beta", "keygen", "--out", path(&owner)]));
    let init = json_output(&run(&[
        "beta",
        "init",
        "--state-dir",
        path(&state),
        "--owner",
        DID,
        "--signer-file",
        path(&owner),
    ]));
    let base = [
        "beta",
        "content",
        "--state-dir",
        path(&state),
        "--replica-dir",
        path(&replica),
        "--owner",
        DID,
        "--vault-id",
        init["vaultId"].as_str().unwrap(),
    ];
    let owner_run = |args: &[&str]| {
        let mut command = base.to_vec();
        command.extend(["--signer-file", path(&owner)]);
        command.extend_from_slice(args);
        run(&command)
    };

    let item = json_output(&owner_run(&[
        "publish",
        "--zone",
        "keep",
        "--input",
        path(&input),
    ]));
    let id = item["item"].as_str().unwrap();
    let issued = json_output(&owner_run(&["recovery-issue", "--out-dir", path(&shares)]));
    let paths: Vec<_> = issued["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|path| path.as_str().unwrap())
        .collect();
    assert_eq!(paths.len(), 5);
    let mut drill = base.to_vec();
    drill.extend([
        "recovery-drill",
        "--share",
        paths[0],
        "--share",
        paths[1],
        "--share",
        paths[2],
    ]);
    json_output(&run(&drill));
    for share in paths.iter().take(4) {
        json_output(&owner_run(&["recovery-confirm", "--share", share]));
    }
    assert_eq!(owner_run(&["recovery-activate"]).status.code(), Some(4));
    json_output(&owner_run(&["recovery-confirm", "--share", paths[4]]));
    json_output(&owner_run(&["recovery-activate"]));
    let mut recover = base.to_vec();
    recover.extend([
        "--recovery-share",
        paths[0],
        "--recovery-share",
        paths[1],
        "--recovery-share",
        paths[2],
        "read",
        "--item",
        id,
        "--out",
        path(&output),
    ]);
    json_output(&run(&recover));
    assert_eq!(fs::read(&output).unwrap(), b"recovery fixture");
    assert_eq!(
        fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn beta_matrix_zone_and_app_serve_enforce_offline_parity_and_loopback_guard() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("authority");
    let replica = dir.path().join("replica");
    let input = dir.path().join("input");
    let owner = dir.path().join("owner.json");
    fs::write(&input, b"parity fixture").unwrap();
    fs::set_permissions(&input, fs::Permissions::from_mode(0o600)).unwrap();

    json_output(&run(&["beta", "keygen", "--out", path(&owner)]));
    let initialized = json_output(&run(&[
        "beta",
        "init",
        "--state-dir",
        path(&state),
        "--owner",
        DID,
        "--signer-file",
        path(&owner),
    ]));
    let vault = initialized["vaultId"].as_str().unwrap();

    json_output(&run(&[
        "beta",
        "content",
        "--state-dir",
        path(&state),
        "--replica-dir",
        path(&replica),
        "--owner",
        DID,
        "--vault-id",
        vault,
        "--signer-file",
        path(&owner),
        "publish",
        "--zone",
        "keep",
        "--input",
        path(&input),
    ]));

    let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/beta-access/expected_denials.json");
    let fixture: Value = serde_json::from_slice(&fs::read(&fixture_path).unwrap()).unwrap();
    let expected_banner = fixture["offlineBanner"].as_str().unwrap();

    let online_matrix = json_output(&run(&[
        "beta",
        "matrix",
        "--state-dir",
        path(&state),
        "--replica-dir",
        path(&replica),
        "--owner",
        DID,
        "--vault-id",
        vault,
    ]));
    assert_eq!(online_matrix["authorityReachable"], true);
    assert!(online_matrix["offlineBanner"].is_null());
    assert_eq!(online_matrix["rows"][0]["account"], DID);
    assert_eq!(online_matrix["rows"][0]["castle"]["level"], "member");
    assert_eq!(online_matrix["rows"][0]["keep"]["level"], "principal");

    let offline_matrix = json_output(&run(&[
        "beta",
        "matrix",
        "--replica-dir",
        path(&replica),
        "--owner",
        DID,
        "--vault-id",
        vault,
    ]));
    assert_eq!(offline_matrix["authorityReachable"], false);
    assert_eq!(offline_matrix["offlineBanner"], expected_banner);

    let offline_town = json_output(&run(&[
        "beta",
        "zone",
        "--replica-dir",
        path(&replica),
        "--owner",
        DID,
        "--vault-id",
        vault,
        "--zone",
        "public-town",
    ]));
    assert_eq!(offline_town["zone"], "publicTown");
    assert_eq!(offline_town["authorityReachable"], false);
    assert_eq!(offline_town["offlineBanner"], expected_banner);

    let offline_castle = json_output(&run(&[
        "beta",
        "zone",
        "--replica-dir",
        path(&replica),
        "--owner",
        DID,
        "--vault-id",
        vault,
        "--zone",
        "castle",
    ]));
    assert_eq!(offline_castle["zone"], "castle");
    assert_eq!(offline_castle["authorityReachable"], false);
    assert_eq!(offline_castle["offlineBanner"], expected_banner);
    assert_eq!(
        offline_castle["denial"],
        fixture["denialReasons"]["authorityUnreachable"]
    );
    assert_eq!(offline_castle["allowedActions"], serde_json::json!([]));
    assert_eq!(offline_castle["items"], serde_json::json!([]));

    let non_loopback = run(&[
        "beta",
        "app-serve",
        "--state-dir",
        path(&state),
        "--replica-dir",
        path(&replica),
        "--owner",
        DID,
        "--vault-id",
        vault,
        "--listen",
        "0.0.0.0:0",
    ]);
    assert!(!non_loopback.status.success());
}

#[test]
fn beta_app_serve_publishes_to_real_local_replica() {
    use std::io::{BufRead, BufReader};

    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("authority");
    let replica = dir.path().join("replica");
    let owner = dir.path().join("owner.json");
    let token_out = dir.path().join("api.token");

    json_output(&run(&["beta", "keygen", "--out", path(&owner)]));
    let initialized = json_output(&run(&[
        "beta",
        "init",
        "--state-dir",
        path(&state),
        "--owner",
        DID,
        "--signer-file",
        path(&owner),
    ]));
    let vault = initialized["vaultId"].as_str().unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_keytog"))
        .args([
            "beta",
            "app-serve",
            "--state-dir",
            path(&state),
            "--replica-dir",
            path(&replica),
            "--owner",
            DID,
            "--vault-id",
            vault,
            "--signer-file",
            path(&owner),
            "--listen",
            "127.0.0.1:0",
            "--token-out",
            path(&token_out),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut buf = String::new();
    let startup: Value = loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 {
            let out = child.wait_with_output().unwrap();
            panic!(
                "app-serve exited early (status={}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }
        buf.push_str(&line);
        if let Ok(val) = serde_json::from_str::<Value>(&buf) {
            break val;
        }
    };
    let listen = startup["listen"].as_str().unwrap().to_owned();
    let token = fs::read_to_string(&token_out).unwrap().trim().to_owned();

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let http = reqwest::Client::new();
        let base = format!("http://{listen}");
        let preview_resp = http
            .post(format!("{base}/v1/publish/preview"))
            .bearer_auth(&token)
            .json(&serde_json::json!({ "audience": { "kind": "castle" } }))
            .send()
            .await
            .unwrap();
        assert_eq!(preview_resp.status(), 200);
        let preview: Value = preview_resp.json().await.unwrap();
        let payload = data_encoding::BASE64.encode(b"published via app-serve");
        let resp = http
            .post(format!("{base}/v1/publish"))
            .bearer_auth(&token)
            .json(&serde_json::json!({
                "audience": { "kind": "castle" },
                "plaintextBase64": payload,
                "acknowledgedPreview": true,
                "expectedBinding": preview["binding"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let published: Value = resp.json().await.unwrap();
        let object_id = published["objectId"].as_str().unwrap();

        let opened = http
            .get(format!("{base}/v1/items/{object_id}"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(opened.status(), 200);
        let item: Value = opened.json().await.unwrap();
        assert_eq!(item["contentBase64"], payload);
    });

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn beta_content_revoke_requires_confirm_non_tty_and_corrupted_chunk_leaves_no_output() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("authority");
    let replica = dir.path().join("replica");
    let owner = dir.path().join("owner.json");
    let member_did = "did:plc:memberaaaaaaaaaaaaaaaaaa";

    json_output(&run(&["beta", "keygen", "--out", path(&owner)]));

    let initialized = json_output(&run(&[
        "beta",
        "init",
        "--state-dir",
        path(&state),
        "--owner",
        DID,
        "--signer-file",
        path(&owner),
    ]));
    let vault = initialized["vaultId"].as_str().unwrap().to_owned();

    // Non-TTY revoke without --confirm or --yes must fail with usage error (exit code 1)
    // after printing D3 consequences.
    let unconfirmed = run(&[
        "beta",
        "content",
        "--state-dir",
        path(&state),
        "--replica-dir",
        path(&replica),
        "--owner",
        DID,
        "--vault-id",
        &vault,
        "--signer-file",
        path(&owner),
        "revoke",
        "--to",
        member_did,
    ]);
    assert_eq!(unconfirmed.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&unconfirmed.stderr);
    assert!(stderr.contains("Stops future access"));

    // With --yes it passes the confirmation gate and reaches AppSession::execute.
    let confirmed = run(&[
        "beta",
        "content",
        "--state-dir",
        path(&state),
        "--replica-dir",
        path(&replica),
        "--owner",
        DID,
        "--vault-id",
        &vault,
        "--signer-file",
        path(&owner),
        "revoke",
        "--to",
        member_did,
        "--yes",
    ]);
    assert_ne!(confirmed.status.code(), Some(1));

    // Publish a multi-chunk (>1 MiB) item, corrupt a blob, and verify `read --out` leaves zero artifacts.
    let big_input = dir.path().join("big.bin");
    let payload = vec![0x42u8; 1024 * 1024 + 512];
    fs::write(&big_input, &payload).unwrap();
    fs::set_permissions(&big_input, fs::Permissions::from_mode(0o600)).unwrap();

    let published = json_output(&run(&[
        "beta",
        "content",
        "--state-dir",
        path(&state),
        "--replica-dir",
        path(&replica),
        "--owner",
        DID,
        "--vault-id",
        &vault,
        "--signer-file",
        path(&owner),
        "publish",
        "--zone",
        "keep",
        "--input",
        path(&big_input),
    ]));
    let item_id = published["item"].as_str().unwrap();

    let blobs_dir = replica.join("blobs");
    let mut blobs: Vec<_> = fs::read_dir(&blobs_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    blobs.sort();
    assert!(blobs.len() >= 2, "expected multi-chunk blobs");
    let last_blob = blobs.last().unwrap();
    let mut corrupted = fs::read(last_blob).unwrap();
    corrupted[0] ^= 0xff;
    fs::write(last_blob, corrupted).unwrap();

    let out_dir = dir.path().join("out");
    fs::create_dir_all(&out_dir).unwrap();
    let out_file = out_dir.join("recovered.bin");
    let read_out = run(&[
        "beta",
        "content",
        "--state-dir",
        path(&state),
        "--replica-dir",
        path(&replica),
        "--owner",
        DID,
        "--vault-id",
        &vault,
        "--signer-file",
        path(&owner),
        "read",
        "--item",
        item_id,
        "--out",
        path(&out_file),
    ]);
    assert!(!read_out.status.success());
    assert!(!out_file.exists());
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);
}
