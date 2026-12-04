//! Test-only token minting: generated signing keys, their JWKs, and signed
//! compact JWS tokens. Used by the unit tests and by the `mint` tool behind
//! the integration test; it is not part of the module.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};

use crate::jwks::Alg;

enum Pair {
    Ecdsa(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

/// A signing key with its key id.
pub struct SigningKey {
    pub kid: String,
    pub alg: Alg,
    pkcs8: Vec<u8>,
    pair: Pair,
}

fn ecdsa_alg(alg: Alg) -> Option<&'static signature::EcdsaSigningAlgorithm> {
    match alg {
        Alg::ES256 => Some(&signature::ECDSA_P256_SHA256_FIXED_SIGNING),
        Alg::ES384 => Some(&signature::ECDSA_P384_SHA384_FIXED_SIGNING),
        _ => None,
    }
}

impl SigningKey {
    /// Generates a key. ring can't generate RSA keys, so `alg` must be
    /// ES256, ES384 or EdDSA.
    pub fn generate(alg: Alg, kid: &str) -> Result<SigningKey, String> {
        let rng = SystemRandom::new();
        let pkcs8 = match (ecdsa_alg(alg), alg) {
            (Some(ec), _) => EcdsaKeyPair::generate_pkcs8(ec, &rng),
            (None, Alg::EdDSA) => Ed25519KeyPair::generate_pkcs8(&rng),
            _ => return Err(format!("can't generate {alg:?} keys")),
        }
        .map_err(|_| "key generation failed")?;
        SigningKey::from_pkcs8(alg, kid, pkcs8.as_ref())
    }

    /// Loads a key written by [`SigningKey::pkcs8`].
    pub fn from_pkcs8(alg: Alg, kid: &str, der: &[u8]) -> Result<SigningKey, String> {
        let pair = match ecdsa_alg(alg) {
            Some(ec) => EcdsaKeyPair::from_pkcs8(ec, der, &SystemRandom::new()).map(Pair::Ecdsa),
            None => Ed25519KeyPair::from_pkcs8(der).map(Pair::Ed25519),
        }
        .map_err(|e| format!("bad PKCS#8 key: {e}"))?;
        Ok(SigningKey {
            kid: kid.into(),
            alg,
            pkcs8: der.to_vec(),
            pair,
        })
    }

    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// The public JWK, as a Kubernetes issuer would publish it.
    pub fn jwk(&self) -> Value {
        let b64 = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
        match &self.pair {
            Pair::Ecdsa(p) => {
                // Uncompressed point: 0x04 || x || y.
                let point = &p.public_key().as_ref()[1..];
                let (x, y) = point.split_at(point.len() / 2);
                let crv = if self.alg == Alg::ES256 {
                    "P-256"
                } else {
                    "P-384"
                };
                json!({"use": "sig", "kty": "EC", "kid": self.kid, "crv": crv,
                       "alg": format!("{:?}", self.alg), "x": b64(x), "y": b64(y)})
            }
            Pair::Ed25519(p) => json!({"use": "sig", "kty": "OKP", "kid": self.kid,
                "crv": "Ed25519", "alg": "EdDSA", "x": b64(p.public_key().as_ref())}),
        }
    }

    /// Signs `claims` with the usual header (`alg`, `kid`, `typ`).
    pub fn token(&self, claims: &Value) -> String {
        let header = json!({"alg": format!("{:?}", self.alg), "kid": self.kid, "typ": "JWT"});
        self.sign(&header, claims)
    }

    /// Signs with an arbitrary header, for tokens that lie about their `alg`.
    pub fn sign(&self, header: &Value, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let sig = match &self.pair {
            Pair::Ecdsa(p) => p
                .sign(&SystemRandom::new(), input.as_bytes())
                .expect("ECDSA signing")
                .as_ref()
                .to_vec(),
            Pair::Ed25519(p) => p.sign(input.as_bytes()).as_ref().to_vec(),
        };
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }
}
