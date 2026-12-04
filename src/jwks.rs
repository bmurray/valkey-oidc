//! Signing algorithms and the issuer's key set.
//!
//! Only asymmetric JWS algorithms exist here, so `none` and the HMAC family
//! (`HS*`) can never be selected: a token naming them fails to parse.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature;
use serde::Deserialize;

/// A supported JWS `alg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alg {
    ES256,
    ES384,
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    EdDSA,
}

impl Alg {
    /// Parses a JWS `alg` name. Returns `None` for anything unsupported,
    /// including `none` and `HS*`.
    pub fn from_name(name: &str) -> Option<Alg> {
        Some(match name {
            "ES256" => Alg::ES256,
            "ES384" => Alg::ES384,
            "RS256" => Alg::RS256,
            "RS384" => Alg::RS384,
            "RS512" => Alg::RS512,
            "PS256" => Alg::PS256,
            "PS384" => Alg::PS384,
            "PS512" => Alg::PS512,
            "EdDSA" => Alg::EdDSA,
            _ => return None,
        })
    }
}

/// Public key material from one JWK.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Material {
    /// Uncompressed SEC1 point (`04 || x || y`).
    P256(Vec<u8>),
    P384(Vec<u8>),
    /// Big-endian modulus (no leading zeros) and exponent.
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    Ed25519(Vec<u8>),
}

/// One verification key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    material: Material,
    /// The JWK's own `alg`, if it pins one.
    alg: Option<Alg>,
}

impl Key {
    /// Whether this key may verify `alg`: the key type must fit the
    /// algorithm, and a JWK that names an `alg` allows only that one.
    pub fn accepts(&self, alg: Alg) -> bool {
        if self.alg.is_some_and(|pinned| pinned != alg) {
            return false;
        }
        matches!(
            (&self.material, alg),
            (Material::P256(_), Alg::ES256)
                | (Material::P384(_), Alg::ES384)
                | (
                    Material::Rsa { .. },
                    Alg::RS256 | Alg::RS384 | Alg::RS512 | Alg::PS256 | Alg::PS384 | Alg::PS512
                )
                | (Material::Ed25519(_), Alg::EdDSA)
        )
    }

    /// Verifies a JWS signature over `message` (`header.payload`). The
    /// caller must have checked [`Key::accepts`].
    pub fn verify(&self, alg: Alg, message: &[u8], sig: &[u8]) -> bool {
        use signature::*;
        // JWS ECDSA signatures are the fixed-width r || s form (RFC 7518 3.4).
        let unparsed = |ring_alg: &'static dyn VerificationAlgorithm, key: &[u8]| {
            UnparsedPublicKey::new(ring_alg, key)
                .verify(message, sig)
                .is_ok()
        };
        match (&self.material, alg) {
            (Material::P256(point), Alg::ES256) => unparsed(&ECDSA_P256_SHA256_FIXED, point),
            (Material::P384(point), Alg::ES384) => unparsed(&ECDSA_P384_SHA384_FIXED, point),
            (Material::Ed25519(x), Alg::EdDSA) => unparsed(&ED25519, x),
            (Material::Rsa { n, e }, _) => {
                let params: &RsaParameters = match alg {
                    Alg::RS256 => &RSA_PKCS1_2048_8192_SHA256,
                    Alg::RS384 => &RSA_PKCS1_2048_8192_SHA384,
                    Alg::RS512 => &RSA_PKCS1_2048_8192_SHA512,
                    Alg::PS256 => &RSA_PSS_2048_8192_SHA256,
                    Alg::PS384 => &RSA_PSS_2048_8192_SHA384,
                    Alg::PS512 => &RSA_PSS_2048_8192_SHA512,
                    _ => return false,
                };
                RsaPublicKeyComponents { n, e }
                    .verify(params, message, sig)
                    .is_ok()
            }
            _ => false,
        }
    }
}

/// The issuer's verification keys by `kid`, and the algorithms its
/// discovery document allows.
#[derive(Debug, Clone, Default)]
pub struct KeySet {
    algs: HashSet<Alg>,
    keys: HashMap<String, Key>,
}

impl KeySet {
    /// Builds a key set from discovery's `id_token_signing_alg_values_supported`
    /// and a JWKS document. Keys and algorithms that can't be used are
    /// skipped and described in the returned warnings; a set with no usable
    /// algorithm or key is an error.
    pub fn new(discovery_algs: &[String], jwks: &[u8]) -> Result<(KeySet, Vec<String>), String> {
        let mut warnings = Vec::new();
        let mut set = KeySet::default();

        for name in discovery_algs {
            match Alg::from_name(name) {
                Some(alg) => {
                    set.algs.insert(alg);
                }
                None => warnings.push(format!("ignoring unsupported signing algorithm {name:?}")),
            }
        }
        if set.algs.is_empty() {
            return Err(format!(
                "discovery lists no supported signing algorithm (got {discovery_algs:?})"
            ));
        }

        #[derive(Deserialize)]
        struct Jwks {
            keys: Vec<serde_json::Value>,
        }
        let jwks: Jwks =
            serde_json::from_slice(jwks).map_err(|e| format!("JWKS is not valid JSON: {e}"))?;

        for raw in jwks.keys {
            match parse_jwk(raw) {
                Ok((kid, key)) => match set.keys.entry(kid) {
                    Entry::Occupied(e) => {
                        warnings.push(format!("ignoring duplicate key id {:?}", e.key()))
                    }
                    Entry::Vacant(e) => {
                        e.insert(key);
                    }
                },
                Err(e) => warnings.push(format!("ignoring JWKS entry: {e}")),
            }
        }
        if set.keys.is_empty() {
            return Err("JWKS has no usable keys".into());
        }
        Ok((set, warnings))
    }

    /// Whether discovery allows `alg`.
    pub fn allows(&self, alg: Alg) -> bool {
        self.algs.contains(&alg)
    }

    pub fn get(&self, kid: &str) -> Option<&Key> {
        self.keys.get(kid)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Key ids, sorted, for log messages.
    pub fn kids(&self) -> Vec<&str> {
        let mut kids: Vec<_> = self.keys.keys().map(String::as_str).collect();
        kids.sort_unstable();
        kids
    }
}

/// The JWK members this module reads (RFC 7517, 7518, 8037).
#[derive(Deserialize)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    #[serde(rename = "use")]
    use_: Option<String>,
    alg: Option<String>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

fn parse_jwk(raw: serde_json::Value) -> Result<(String, Key), String> {
    let jwk: Jwk = serde_json::from_value(raw).map_err(|e| format!("malformed JWK: {e}"))?;
    let kid = jwk.kid.ok_or("key has no kid")?;
    if let Some(u) = jwk.use_.as_deref().filter(|u| *u != "sig") {
        return Err(format!("key {kid:?} has use {u:?}, not \"sig\""));
    }
    let alg = match jwk.alg.as_deref() {
        None => None,
        Some(a) => Some(
            Alg::from_name(a).ok_or_else(|| format!("key {kid:?} has unsupported alg {a:?}"))?,
        ),
    };
    let b64 = |field: Option<String>, name: &str| -> Result<Vec<u8>, String> {
        let s = field.ok_or_else(|| format!("key {kid:?} has no {name}"))?;
        URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|_| format!("key {kid:?} has a malformed {name}"))
    };

    let material = match (jwk.kty.as_str(), jwk.crv.as_deref()) {
        ("EC", Some(crv @ ("P-256" | "P-384"))) => {
            let size = if crv == "P-256" { 32 } else { 48 };
            let (x, y) = (b64(jwk.x, "x")?, b64(jwk.y, "y")?);
            if x.len() != size || y.len() != size {
                return Err(format!("key {kid:?} has wrong-sized {crv} coordinates"));
            }
            let point = [&[0x04][..], &x, &y].concat();
            if crv == "P-256" {
                Material::P256(point)
            } else {
                Material::P384(point)
            }
        }
        ("RSA", _) => {
            let mut n = b64(jwk.n, "n")?;
            let e = b64(jwk.e, "e")?;
            // ring wants the minimal big-endian encoding.
            let zeros = n.iter().take_while(|b| **b == 0).count();
            n.drain(..zeros);
            Material::Rsa { n, e }
        }
        ("OKP", Some("Ed25519")) => {
            let x = b64(jwk.x, "x")?;
            if x.len() != 32 {
                return Err(format!("key {kid:?} has a wrong-sized Ed25519 key"));
            }
            Material::Ed25519(x)
        }
        (kty, crv) => {
            return Err(format!(
                "key {kid:?} has unsupported type {kty:?} (crv {crv:?})"
            ));
        }
    };
    let key = Key { material, alg };
    if let Some(a) = alg.filter(|a| !key.accepts(*a)) {
        return Err(format!(
            "key {kid:?} names alg {a:?}, which doesn't fit its key type"
        ));
    }
    Ok((kid, key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn algs(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    fn ec384(kid: &str) -> serde_json::Value {
        json!({"kty": "EC", "crv": "P-384", "kid": kid, "use": "sig", "alg": "ES384",
               "x": URL_SAFE_NO_PAD.encode([1u8; 48]), "y": URL_SAFE_NO_PAD.encode([2u8; 48])})
    }

    #[test]
    fn none_and_hmac_are_never_algorithms() {
        for name in [
            "none", "None", "HS256", "HS384", "HS512", "ES512", "", "es384",
        ] {
            assert_eq!(Alg::from_name(name), None, "{name}");
        }
    }

    #[test]
    fn builds_key_set_and_skips_unusable_keys() {
        let jwks = json!({"keys": [
            ec384("good"),
            ec384("good"),
            {"kty": "oct", "kid": "hmac", "k": "c2VjcmV0"},
            {"kty": "EC", "crv": "P-384", "kid": "enc", "use": "enc",
             "x": URL_SAFE_NO_PAD.encode([1u8; 48]), "y": URL_SAFE_NO_PAD.encode([2u8; 48])},
            {"kty": "EC", "crv": "P-384", "kid": "short",
             "x": URL_SAFE_NO_PAD.encode([1u8; 47]), "y": URL_SAFE_NO_PAD.encode([2u8; 48])},
            {"kty": "EC", "crv": "P-384", "kid": "mismatch", "alg": "RS256",
             "x": URL_SAFE_NO_PAD.encode([1u8; 48]), "y": URL_SAFE_NO_PAD.encode([2u8; 48])},
            {"kty": "EC", "crv": "P-384",
             "x": URL_SAFE_NO_PAD.encode([1u8; 48]), "y": URL_SAFE_NO_PAD.encode([2u8; 48])},
            {"kty": "RSA", "kid": "rsa", "n": URL_SAFE_NO_PAD.encode([0, 0, 0xc5, 1]), "e": "AQAB"},
        ]});
        let (set, warnings) = KeySet::new(
            &algs(&["ES384", "none", "HS256"]),
            jwks.to_string().as_bytes(),
        )
        .unwrap();
        assert_eq!(set.kids(), ["good", "rsa"]);
        assert_eq!(warnings.len(), 8, "{warnings:#?}");
        assert!(set.allows(Alg::ES384));
        assert!(!set.allows(Alg::RS256));
        let good = set.get("good").unwrap();
        assert!(good.accepts(Alg::ES384));
        assert!(!good.accepts(Alg::ES256));
        // RSA keys without a pinned alg fit every RSA algorithm, and lose
        // their leading zero bytes.
        let rsa = set.get("rsa").unwrap();
        assert!(rsa.accepts(Alg::RS256) && rsa.accepts(Alg::PS512) && !rsa.accepts(Alg::ES384));
        assert_eq!(
            rsa.material,
            Material::Rsa {
                n: vec![0xc5, 1],
                e: vec![1, 0, 1]
            }
        );
    }

    #[test]
    fn rejects_unusable_documents() {
        let one = json!({"keys": [ec384("k")]}).to_string();
        assert!(KeySet::new(&algs(&["HS256", "none"]), one.as_bytes()).is_err());
        assert!(KeySet::new(&[], one.as_bytes()).is_err());
        assert!(KeySet::new(&algs(&["ES384"]), b"{\"keys\": []}").is_err());
        assert!(KeySet::new(&algs(&["ES384"]), b"not json").is_err());
    }
}
