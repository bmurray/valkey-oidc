//! Fetching the issuer's discovery document and JWKS over HTTPS. Runs only
//! on the refresher thread (see `cache`), never on Valkey's main thread.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use ureq::Agent;
use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig};

use crate::jwks::KeySet;

/// Bounds every request, so blocked clients wait at most this long for a
/// refetch.
const TIMEOUT: Duration = Duration::from_secs(10);
/// Largest discovery document or JWKS read.
const MAX_BODY: u64 = 1024 * 1024;

pub struct Fetcher {
    agent: Agent,
    issuer: String,
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    jwks_uri: String,
    id_token_signing_alg_values_supported: Option<Vec<String>>,
}

impl Fetcher {
    /// Trusts Mozilla's root CAs (built in, as the official Valkey image
    /// has no CA bundle) plus any certificates in `ca_file`. Reads `ca_file`
    /// now, so a bad path fails the module load.
    pub fn new(issuer: &str, ca_file: Option<&Path>) -> Result<Fetcher, String> {
        let mut roots: Vec<Certificate<'static>> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .map(|der| Certificate::from_der(der.as_ref()).to_owned())
            .collect();
        if let Some(path) = ca_file {
            let err = |e: &dyn std::fmt::Display| format!("ca_file {}: {e}", path.display());
            let pem = std::fs::read(path).map_err(|e| err(&e))?;
            let before = roots.len();
            for item in ureq::tls::parse_pem(&pem) {
                if let PemItem::Certificate(cert) = item.map_err(|e| err(&e))? {
                    roots.push(cert);
                }
            }
            if roots.len() == before {
                return Err(err(&"no PEM certificates found"));
            }
        }

        let tls = TlsConfig::builder()
            .root_certs(RootCerts::Specific(Arc::new(roots)))
            .build();
        let config = Agent::config_builder()
            .tls_config(tls)
            .https_only(true)
            // jwks_uri must be what discovery says, not wherever it redirects.
            .max_redirects(0)
            .timeout_global(Some(TIMEOUT))
            .user_agent(concat!("valkey-oidc/", env!("CARGO_PKG_VERSION")))
            .build();
        Ok(Fetcher {
            agent: Agent::new_with_config(config),
            issuer: issuer.to_string(),
        })
    }

    /// Fetches discovery, checks it names our issuer, then fetches the JWKS
    /// it points to. Returns the key set and warnings about skipped entries.
    pub fn fetch(&self) -> Result<(KeySet, Vec<String>), String> {
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        );
        let discovery: Discovery = serde_json::from_slice(&self.get(&url)?)
            .map_err(|e| format!("{url}: not a discovery document: {e}"))?;
        if discovery.issuer != self.issuer {
            return Err(format!(
                "{url} names issuer {:?}, not the configured {:?}",
                discovery.issuer, self.issuer
            ));
        }
        let algs = discovery
            .id_token_signing_alg_values_supported
            .ok_or_else(|| format!("{url} has no id_token_signing_alg_values_supported"))?;
        let jwks = self.get(&discovery.jwks_uri)?;
        KeySet::new(&algs, &jwks).map_err(|e| format!("{}: {e}", discovery.jwks_uri))
    }

    fn get(&self, url: &str) -> Result<Vec<u8>, String> {
        let mut resp = self
            .agent
            .get(url)
            .call()
            .map_err(|e| format!("GET {url}: {e}"))?;
        resp.body_mut()
            .with_config()
            .limit(MAX_BODY)
            .read_to_vec()
            .map_err(|e| format!("GET {url}: {e}"))
    }
}
