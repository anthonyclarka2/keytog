//! Independent AT Protocol DID resolution for beta enrollment.
//!
//! The operator chooses the PLC directory and any allowed did:web origins.
//! An enrollment request supplies an account DID and no destination URLs.

use std::collections::BTreeMap;

use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use reqwest::{StatusCode, Url};
use serde_json::Value;

use crate::oauth::{DpopKey, OAuthEnrollmentBegin, OAuthLoginConfig, oauth_enrollment_begin};
use crate::pds::{PdsTimeouts, read_bounded, validate_base_url};
use crate::storage::StorageError;
use crate::tls::CaTrust;

const DID_DOCUMENT_LIMIT: usize = 64 * 1024;

/// OAuth endpoints and client identity approved by the vault operator.
pub struct EnrollmentOAuthRoute<'a> {
    /// The approved PDS origin.
    pub pds: &'a str,
    /// The approved authorization-server origin.
    pub issuer: &'a str,
    /// The OAuth client metadata URL.
    pub client_id: &'a str,
    /// The registered OAuth callback URI.
    pub redirect_uri: &'a str,
}

/// Resolver configured independently of enrollment applicants.
pub struct EnrollmentResolver {
    plc_directory: Url,
    web_origins: BTreeMap<String, Url>,
    timeouts: PdsTimeouts,
    ca: Option<CaTrust>,
}

impl EnrollmentResolver {
    /// Sets the trusted PLC directory and approved hostname-level web origins.
    ///
    /// HTTP is allowed only for loopback fixtures. A web origin with a
    /// nondefault port is allowed only for the special localhost DID.
    ///
    /// # Errors
    ///
    /// Rejects invalid origins, unsupported web hosts and duplicate DIDs.
    pub fn new(plc_directory: &str, web_origins: &[&str]) -> Result<Self, StorageError> {
        validate_base_url(plc_directory)?;
        let plc_directory = Url::parse(plc_directory)
            .map_err(|_| StorageError::Config("invalid PLC directory origin"))?;
        let mut approved = BTreeMap::new();
        for origin in web_origins {
            validate_base_url(origin)?;
            let origin =
                Url::parse(origin).map_err(|_| StorageError::Config("invalid DID web origin"))?;
            let did = web_did(&origin)?;
            if approved.insert(did, origin).is_some() {
                return Err(StorageError::Config("duplicate DID web origin"));
            }
        }
        Ok(Self {
            plc_directory,
            web_origins: approved,
            timeouts: PdsTimeouts::default(),
            ca: None,
        })
    }

    /// Adds the same private CA trust to DID and OAuth requests.
    #[must_use]
    pub fn with_ca_trust(mut self, ca: CaTrust) -> Self {
        self.ca = Some(ca);
        self
    }

    /// Sets connect and request timeouts for DID and OAuth requests.
    #[must_use]
    pub fn with_timeouts(mut self, timeouts: PdsTimeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// Fetches a fresh DID document and verifies its exact subject.
    ///
    /// # Errors
    ///
    /// Rejects unsupported DIDs, unapproved origins, redirects, invalid
    /// documents, oversized responses or mismatched subjects.
    pub async fn resolve(&self, did: &str) -> Result<Value, StorageError> {
        let endpoint = self.endpoint(did)?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(self.timeouts.connect())
            .timeout(self.timeouts.request());
        if let Some(ca) = &self.ca {
            builder = ca.apply(builder);
        }
        let client = builder.build().map_err(|_| StorageError::Http)?;
        let response = client
            .get(endpoint)
            .send()
            .await
            .map_err(|_| StorageError::Http)?;
        if response.status() != StatusCode::OK {
            return Err(StorageError::Auth);
        }
        let document: Value =
            serde_json::from_slice(&read_bounded(response, DID_DOCUMENT_LIMIT).await?)
                .map_err(|_| StorageError::Auth)?;
        if document.get("id").and_then(Value::as_str) != Some(did) {
            return Err(StorageError::Auth);
        }
        Ok(document)
    }

    /// Starts enrollment using a freshly resolved account document.
    ///
    /// # Errors
    ///
    /// Returns resolution, route, signature or OAuth errors.
    pub async fn begin(
        &self,
        route: &EnrollmentOAuthRoute<'_>,
        request: BetaDeviceEnrollment,
        dpop_key: &DpopKey,
    ) -> Result<OAuthEnrollmentBegin, StorageError> {
        request.verify().map_err(|_| StorageError::Auth)?;
        let did = request.account();
        let document = self.resolve(did).await?;
        let mut login = OAuthLoginConfig::for_identity(
            route.pds,
            route.issuer,
            route.client_id,
            route.redirect_uri,
            did,
            &document,
        )?
        .with_timeouts(self.timeouts);
        if let Some(ca) = &self.ca {
            login = login.with_ca_trust(ca.clone());
        }
        oauth_enrollment_begin(login, request, dpop_key).await
    }

    fn endpoint(&self, did: &str) -> Result<Url, StorageError> {
        if let Some(identifier) = did.strip_prefix("did:plc:") {
            if identifier.len() != 24
                || !identifier
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || matches!(byte, b'2'..=b'7'))
            {
                return Err(StorageError::Auth);
            }
            let mut endpoint = self.plc_directory.clone();
            endpoint.set_path(&format!("/{did}"));
            return Ok(endpoint);
        }
        let mut endpoint = self.web_origins.get(did).ok_or(StorageError::Auth)?.clone();
        endpoint.set_path("/.well-known/did.json");
        Ok(endpoint)
    }
}

fn web_did(origin: &Url) -> Result<String, StorageError> {
    let domain = origin
        .domain()
        .ok_or(StorageError::Config("DID web requires a hostname"))?;
    if domain == "localhost" {
        return Ok(origin.port().map_or_else(
            || "did:web:localhost".to_owned(),
            |port| format!("did:web:localhost%3A{port}"),
        ));
    }
    if origin.port().is_some()
        || !domain.contains('.')
        || domain.ends_with(".arpa")
        || domain.split('.').any(|part| {
            part.is_empty()
                || part.starts_with('-')
                || part.ends_with('-')
                || !part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(StorageError::Config("unsupported DID web origin"));
    }
    Ok(format!("did:web:{domain}"))
}
