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

    use keytog_atproto::beta_access_store::PolicyChange;
    use keytog_core::beta_access::Admission;
    use keytog_core::beta_item::ItemAudience;

    let owner_device = initialized["device"].as_str().unwrap();
    let town = snapshot
        .protected_device_recipients(&ItemAudience::RestrictedTown)
        .unwrap();
    assert_eq!(
        town.keys().map(String::as_str).collect::<Vec<_>>(),
        [owner_device]
    );

    let admitted = state
        .edit(
            snapshot.revision(),
            DID,
            owner_device,
            PolicyChange::IssueAdmission {
                account: MEMBER,
                admission: Admission::Castle,
            },
        )
        .await
        .unwrap();
    let castle = admitted
        .protected_device_recipients(&ItemAudience::Castle)
        .unwrap();
    assert!(castle.contains_key(owner_device));
    assert!(castle.contains_key(device_did));
    let keep = admitted
        .protected_device_recipients(&ItemAudience::Keep)
        .unwrap();
    assert_eq!(
        keep.keys().map(String::as_str).collect::<Vec<_>>(),
        [owner_device]
    );
    let narrow = admitted
        .protected_device_recipients(&ItemAudience::CastleAccounts(vec![
            "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
        ]))
        .unwrap();
    assert_eq!(
        narrow.keys().map(String::as_str).collect::<Vec<_>>(),
        [owner_device]
    );
}
