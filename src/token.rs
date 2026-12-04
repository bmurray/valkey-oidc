//! Token verification: every accept/reject rule, as a pure function of the
//! configuration, the cached key set, the token, the requested ACL user and
//! the clock.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

use crate::config::Config;
use crate::jwks::{Alg, KeySet};

/// Longest token accepted, in bytes. Kubernetes ServiceAccount tokens are
/// around 1 KiB; this bounds the work an unauthenticated client can cause.
pub const MAX_TOKEN_LEN: usize = 16 * 1024;

/// A verified token, and the ACL user it authenticates as.
#[derive(Debug, PartialEq, Eq)]
pub struct Accepted {
    pub sub: String,
    pub kid: String,
    pub user: String,
}

/// Why a token was rejected. The `Display` form is for the server log: it
/// names the subject, key id and users involved, never the token itself.
/// Strings taken from the token are quoted, escaped and clipped.
#[derive(Debug, PartialEq)]
pub enum Reject {
    TooLong(usize),
    Malformed(&'static str),
    /// `alg` is `none`, HMAC, or otherwise unsupported.
    UnsupportedAlg(String),
    /// `alg` is supported but not listed in the issuer's discovery document.
    AlgNotAllowed(Alg),
    CriticalHeader,
    MissingKid,
    /// The JWKS has never been fetched.
    NoKeys,
    WrongIssuer {
        iss: Option<String>,
    },
    UnknownKid(String),
    KeyDoesNotFitAlg {
        kid: String,
        alg: Alg,
    },
    BadSignature {
        kid: String,
    },
    WrongAudience {
        sub: String,
        aud: Vec<String>,
    },
    MissingClaim {
        sub: String,
        claim: &'static str,
    },
    Expired {
        sub: String,
        exp: f64,
    },
    NotYetValid {
        sub: String,
        nbf: f64,
    },
    IssuedBeforeCutoff {
        sub: String,
        iat: f64,
        cutoff: i64,
    },
    UnmappedSubject {
        sub: String,
    },
    WrongUser {
        sub: String,
        mapped: String,
        requested: String,
    },
}

/// Quotes and escapes an untrusted string for a log line, clipped to a
/// sane length.
pub struct Quoted<'a>(pub &'a str);

impl fmt::Display for Quoted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const MAX: usize = 128;
        match self.0.char_indices().nth(MAX) {
            Some((cut, _)) => write!(f, "{:?}...", &self.0[..cut]),
            None => write!(f, "{:?}", self.0),
        }
    }
}

impl fmt::Display for Reject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use Reject::*;
        let q = Quoted;
        match self {
            TooLong(n) => write!(f, "token is {n} bytes, over the {MAX_TOKEN_LEN}-byte limit"),
            Malformed(why) => write!(f, "malformed token: {why}"),
            UnsupportedAlg(alg) => write!(f, "unsupported or forbidden alg {}", q(alg)),
            AlgNotAllowed(alg) => {
                write!(f, "alg {alg:?} is not in the issuer's discovery document")
            }
            CriticalHeader => write!(f, "token has a crit header, which is not supported"),
            MissingKid => write!(f, "token header has no kid"),
            NoKeys => write!(f, "the issuer's JWKS has not been fetched yet"),
            WrongIssuer { iss: Some(iss) } => write!(f, "wrong issuer {}", q(iss)),
            WrongIssuer { iss: None } => write!(f, "token has no iss claim"),
            UnknownKid(kid) => write!(f, "unknown kid {}", q(kid)),
            KeyDoesNotFitAlg { kid, alg } => write!(f, "kid {} can't verify alg {alg:?}", q(kid)),
            BadSignature { kid } => write!(f, "bad signature (kid {})", q(kid)),
            WrongAudience { sub, aud } => {
                let aud: Vec<_> = aud.iter().map(|a| q(a).to_string()).collect();
                write!(f, "wrong audience [{}] (sub {})", aud.join(", "), q(sub))
            }
            MissingClaim { sub, claim } => write!(f, "token has no {claim} claim (sub {})", q(sub)),
            Expired { sub, exp } => write!(f, "token expired at {exp} (sub {})", q(sub)),
            NotYetValid { sub, nbf } => write!(f, "token not valid before {nbf} (sub {})", q(sub)),
            IssuedBeforeCutoff { sub, iat, cutoff } => {
                write!(
                    f,
                    "token issued at {iat}, before not_before {cutoff} (sub {})",
                    q(sub)
                )
            }
            UnmappedSubject { sub } => write!(f, "subject {} is not mapped", q(sub)),
            WrongUser {
                sub,
                mapped,
                requested,
            } => write!(
                f,
                "subject {} maps to user {}, but the client asked for {}",
                q(sub),
                q(mapped),
                q(requested)
            ),
        }
    }
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: Option<String>,
    crit: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

/// Registered claims. NumericDate values may be fractional (RFC 7519 2).
#[derive(Deserialize)]
struct Claims {
    iss: Option<String>,
    sub: Option<String>,
    aud: Option<Audience>,
    exp: Option<f64>,
    nbf: Option<f64>,
    iat: Option<f64>,
}

fn decode<T: for<'de> Deserialize<'de>>(part: &str, what: &'static str) -> Result<T, Reject> {
    let bytes = URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| Reject::Malformed(what))?;
    serde_json::from_slice(&bytes).map_err(|_| Reject::Malformed(what))
}

/// Verifies `token` for a client that asked to authenticate as `user` at
/// Unix time `now`. `keys` is `None` until the JWKS has been fetched.
///
/// The issuer is checked before the key is looked up, so a token from some
/// other issuer is rejected outright and never triggers a JWKS refetch.
pub fn verify(
    cfg: &Config,
    keys: Option<&KeySet>,
    token: &str,
    user: &str,
    now: i64,
) -> Result<Accepted, Reject> {
    if token.len() > MAX_TOKEN_LEN {
        return Err(Reject::TooLong(token.len()));
    }
    let mut parts = token.split('.');
    let (Some(h64), Some(c64), Some(s64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Reject::Malformed(
            "not a compact JWS (header.payload.signature)",
        ));
    };

    // Header: the algorithm must be one we implement, that discovery lists.
    let header: Header = decode(h64, "header is not base64url JSON")?;
    let alg = Alg::from_name(&header.alg).ok_or(Reject::UnsupportedAlg(header.alg))?;
    if header.crit.is_some() {
        return Err(Reject::CriticalHeader);
    }
    let keys = keys.ok_or(Reject::NoKeys)?;
    if !keys.allows(alg) {
        return Err(Reject::AlgNotAllowed(alg));
    }
    let kid = header.kid.ok_or(Reject::MissingKid)?;

    // Unverified until the signature checks out; only the issuer is
    // looked at before then.
    let claims: Claims = decode(c64, "payload is not base64url JSON")?;
    if claims.iss.as_deref() != Some(cfg.issuer.as_str()) {
        return Err(Reject::WrongIssuer { iss: claims.iss });
    }

    // Signature.
    let key = keys
        .get(&kid)
        .ok_or_else(|| Reject::UnknownKid(kid.clone()))?;
    if !key.accepts(alg) {
        return Err(Reject::KeyDoesNotFitAlg { kid, alg });
    }
    let sig = URL_SAFE_NO_PAD
        .decode(s64)
        .map_err(|_| Reject::Malformed("signature is not base64url"))?;
    let signed = &token[..h64.len() + 1 + c64.len()];
    if !key.verify(alg, signed.as_bytes(), &sig) {
        return Err(Reject::BadSignature { kid });
    }

    // Claims.
    let sub = claims.sub.unwrap_or_default();
    let aud = match claims.aud {
        Some(Audience::One(a)) => vec![a],
        Some(Audience::Many(a)) => a,
        None => vec![],
    };
    if !aud.contains(&cfg.audience) {
        return Err(Reject::WrongAudience { sub, aud });
    }
    let leeway = cfg.leeway as f64;
    let now = now as f64;
    let Some(exp) = claims.exp else {
        return Err(Reject::MissingClaim { sub, claim: "exp" });
    };
    if exp <= now - leeway {
        return Err(Reject::Expired { sub, exp });
    }
    if let Some(nbf) = claims.nbf.filter(|nbf| *nbf > now + leeway) {
        return Err(Reject::NotYetValid { sub, nbf });
    }
    if let Some(cutoff) = cfg.not_before {
        let Some(iat) = claims.iat else {
            return Err(Reject::MissingClaim { sub, claim: "iat" });
        };
        if iat < cutoff as f64 {
            return Err(Reject::IssuedBeforeCutoff { sub, iat, cutoff });
        }
    }

    // Subject to ACL user.
    if sub.is_empty() {
        return Err(Reject::MissingClaim { sub, claim: "sub" });
    }
    let Some(mapped) = cfg.map.get(&sub) else {
        return Err(Reject::UnmappedSubject { sub });
    };
    if mapped != user {
        return Err(Reject::WrongUser {
            sub,
            mapped: mapped.clone(),
            requested: user.into(),
        });
    }
    Ok(Accepted {
        sub,
        kid,
        user: mapped.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mint::SigningKey;
    use serde_json::{Value, json};

    const ISS: &str = "https://oidc.example.com";
    const SUB: &str = "system:serviceaccount:ao-acme:agentorange";
    const NOW: i64 = 1_800_000_000;

    fn config() -> Config {
        Config::parse(
            &format!(
                "issuer {ISS} audience valkey map {SUB}=agentorange \
                 map system:serviceaccount:ao-acme:other=default"
            )
            .split_whitespace()
            .map(String::from)
            .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    struct Fixture {
        cfg: Config,
        key: SigningKey,
        keys: KeySet,
    }

    impl Fixture {
        fn new() -> Fixture {
            Fixture::with(Alg::ES384, &["ES384"])
        }

        fn with(alg: Alg, discovery: &[&str]) -> Fixture {
            let key = SigningKey::generate(alg, "kid-1").unwrap();
            let other = SigningKey::generate(Alg::ES256, "kid-256").unwrap();
            let jwks = json!({"keys": [key.jwk(), other.jwk()]}).to_string();
            let algs: Vec<String> = discovery.iter().map(|s| s.to_string()).collect();
            let (keys, _) = KeySet::new(&algs, jwks.as_bytes()).unwrap();
            Fixture {
                cfg: config(),
                key,
                keys,
            }
        }

        fn claims() -> Value {
            json!({"iss": ISS, "sub": SUB, "aud": ["valkey"],
                   "iat": NOW - 60, "nbf": NOW - 60, "exp": NOW + 3540,
                   "kubernetes.io": {"namespace": "ao-acme"}})
        }

        fn check(&self, token: &str, user: &str) -> Result<Accepted, Reject> {
            verify(&self.cfg, Some(&self.keys), token, user, NOW)
        }

        /// Signs `claims` with one field changed (`Value::Null` removes it).
        fn with_claim(&self, name: &str, value: Value) -> String {
            let mut claims = Fixture::claims();
            if value.is_null() {
                claims.as_object_mut().unwrap().remove(name);
            } else {
                claims[name] = value;
            }
            self.key.token(&claims)
        }
    }

    fn b64(v: &Value) -> String {
        URL_SAFE_NO_PAD.encode(v.to_string())
    }

    #[test]
    fn accepts_valid_token() {
        let f = Fixture::new();
        let got = f
            .check(&f.key.token(&Fixture::claims()), "agentorange")
            .unwrap();
        assert_eq!(
            got,
            Accepted {
                sub: SUB.into(),
                kid: "kid-1".into(),
                user: "agentorange".into()
            }
        );
    }

    #[test]
    fn accepts_other_algorithms_listed_in_discovery() {
        for alg in [Alg::ES256, Alg::EdDSA] {
            let f = Fixture::with(alg, &["ES256", "ES384", "EdDSA"]);
            assert!(
                f.check(&f.key.token(&Fixture::claims()), "agentorange")
                    .is_ok(),
                "{alg:?}"
            );
        }
    }

    #[test]
    fn accepts_string_audience_and_mapped_default_user() {
        let f = Fixture::new();
        assert!(
            f.check(&f.with_claim("aud", json!("valkey")), "agentorange")
                .is_ok()
        );
        assert!(
            f.check(&f.with_claim("aud", json!(["x", "valkey"])), "agentorange")
                .is_ok()
        );
        // `AUTH <token>` arrives as user "default", which only an explicit
        // mapping allows.
        let other = f.with_claim("sub", json!("system:serviceaccount:ao-acme:other"));
        assert!(f.check(&other, "default").is_ok());
    }

    #[test]
    fn rejects_bare_auth_as_default_user() {
        let f = Fixture::new();
        let err = f
            .check(&f.key.token(&Fixture::claims()), "default")
            .unwrap_err();
        assert!(matches!(err, Reject::WrongUser { .. }), "{err:?}");
    }

    #[test]
    fn rejects_wrong_user() {
        let f = Fixture::new();
        let err = f
            .check(&f.key.token(&Fixture::claims()), "admin")
            .unwrap_err();
        assert_eq!(
            err,
            Reject::WrongUser {
                sub: SUB.into(),
                mapped: "agentorange".into(),
                requested: "admin".into()
            }
        );
    }

    #[test]
    fn rejects_unmapped_or_missing_subject() {
        let f = Fixture::new();
        // Another namespace's agentorange ServiceAccount.
        let t = f.with_claim("sub", json!("system:serviceaccount:ao-other:agentorange"));
        assert!(matches!(
            f.check(&t, "agentorange"),
            Err(Reject::UnmappedSubject { .. })
        ));
        let t = f.with_claim("sub", Value::Null);
        assert!(matches!(
            f.check(&t, "agentorange"),
            Err(Reject::MissingClaim { claim: "sub", .. })
        ));
    }

    #[test]
    fn rejects_wrong_or_missing_audience() {
        let f = Fixture::new();
        for aud in [
            json!("kubernetes"),
            json!(["a", "b"]),
            json!([]),
            json!("VALKEY"),
        ] {
            let err = f
                .check(&f.with_claim("aud", aud.clone()), "agentorange")
                .unwrap_err();
            assert!(
                matches!(err, Reject::WrongAudience { .. }),
                "{aud}: {err:?}"
            );
        }
        let err = f
            .check(&f.with_claim("aud", Value::Null), "agentorange")
            .unwrap_err();
        assert!(matches!(err, Reject::WrongAudience { .. }));
    }

    #[test]
    fn rejects_wrong_or_missing_issuer() {
        let f = Fixture::new();
        for iss in [
            json!("https://evil.example.com"),
            json!("https://oidc.example.com/"),
            Value::Null,
        ] {
            let err = f
                .check(&f.with_claim("iss", iss.clone()), "agentorange")
                .unwrap_err();
            assert!(matches!(err, Reject::WrongIssuer { .. }), "{iss}: {err:?}");
        }
    }

    #[test]
    fn expiry_honours_leeway() {
        let f = Fixture::new();
        // exp must be later than now - leeway (30s).
        assert!(
            f.check(&f.with_claim("exp", json!(NOW - 29)), "agentorange")
                .is_ok()
        );
        assert!(matches!(
            f.check(&f.with_claim("exp", json!(NOW - 30)), "agentorange"),
            Err(Reject::Expired { .. })
        ));
        assert!(matches!(
            f.check(&f.with_claim("exp", Value::Null), "agentorange"),
            Err(Reject::MissingClaim { claim: "exp", .. })
        ));
        let mut strict = Fixture::new();
        strict.cfg.leeway = 0;
        assert!(matches!(
            strict.check(&strict.with_claim("exp", json!(NOW)), "agentorange"),
            Err(Reject::Expired { .. })
        ));
    }

    #[test]
    fn not_valid_before_nbf_plus_leeway() {
        let f = Fixture::new();
        assert!(
            f.check(&f.with_claim("nbf", json!(NOW + 30)), "agentorange")
                .is_ok()
        );
        assert!(
            f.check(&f.with_claim("nbf", Value::Null), "agentorange")
                .is_ok()
        );
        assert!(matches!(
            f.check(&f.with_claim("nbf", json!(NOW + 31)), "agentorange"),
            Err(Reject::NotYetValid { .. })
        ));
    }

    #[test]
    fn not_before_revokes_older_tokens() {
        let mut f = Fixture::new();
        f.cfg.not_before = Some(NOW - 60);
        assert!(
            f.check(&f.key.token(&Fixture::claims()), "agentorange")
                .is_ok()
        );
        f.cfg.not_before = Some(NOW - 59);
        assert!(matches!(
            f.check(&f.key.token(&Fixture::claims()), "agentorange"),
            Err(Reject::IssuedBeforeCutoff { .. })
        ));
        assert!(matches!(
            f.check(&f.with_claim("iat", Value::Null), "agentorange"),
            Err(Reject::MissingClaim { claim: "iat", .. })
        ));
    }

    #[test]
    fn rejects_alg_none_and_hmac() {
        let f = Fixture::new();
        let claims = b64(&Fixture::claims());
        for alg in ["none", "HS256", "HS384"] {
            let header = b64(&json!({"alg": alg, "kid": "kid-1", "typ": "JWT"}));
            for sig in ["", "c2lnbmF0dXJl"] {
                let token = format!("{header}.{claims}.{sig}");
                assert_eq!(
                    f.check(&token, "agentorange"),
                    Err(Reject::UnsupportedAlg(alg.into())),
                    "{alg} {sig:?}"
                );
            }
        }
    }

    #[test]
    fn rejects_algorithms_discovery_does_not_list() {
        // The key is ES384, but discovery only lists ES256.
        let f = Fixture::with(Alg::ES384, &["ES256"]);
        assert_eq!(
            f.check(&f.key.token(&Fixture::claims()), "agentorange"),
            Err(Reject::AlgNotAllowed(Alg::ES384))
        );
    }

    #[test]
    fn rejects_alg_that_does_not_fit_the_key() {
        // Header claims ES256 but names the ES384 key.
        let f = Fixture::with(Alg::ES384, &["ES256", "ES384"]);
        let token = f
            .key
            .sign(&json!({"alg": "ES256", "kid": "kid-1"}), &Fixture::claims());
        assert!(matches!(
            f.check(&token, "agentorange"),
            Err(Reject::KeyDoesNotFitAlg { .. })
        ));
    }

    #[test]
    fn rejects_unknown_or_missing_kid() {
        let f = Fixture::new();
        let stranger = SigningKey::generate(Alg::ES384, "kid-new").unwrap();
        assert_eq!(
            f.check(&stranger.token(&Fixture::claims()), "agentorange"),
            Err(Reject::UnknownKid("kid-new".into()))
        );
        let token = f.key.sign(&json!({"alg": "ES384"}), &Fixture::claims());
        assert_eq!(f.check(&token, "agentorange"), Err(Reject::MissingKid));
    }

    #[test]
    fn foreign_issuer_is_rejected_before_kid_lookup() {
        // So tokens from other issuers never cause a JWKS refetch.
        let f = Fixture::new();
        let stranger = SigningKey::generate(Alg::ES384, "kid-new").unwrap();
        let mut claims = Fixture::claims();
        claims["iss"] = json!("https://other.example.com");
        assert!(matches!(
            f.check(&stranger.token(&claims), "agentorange"),
            Err(Reject::WrongIssuer { .. })
        ));
    }

    #[test]
    fn rejects_bad_signatures() {
        let f = Fixture::new();
        let token = f.key.token(&Fixture::claims());
        let (signed, sig) = token.rsplit_once('.').unwrap();
        let bad = Reject::BadSignature {
            kid: "kid-1".into(),
        };

        // Signed by a different key that reuses the kid.
        let imposter = SigningKey::generate(Alg::ES384, "kid-1").unwrap();
        assert_eq!(
            f.check(&imposter.token(&Fixture::claims()), "agentorange"),
            Err(bad)
        );

        // Flipped signature byte.
        let mut raw = URL_SAFE_NO_PAD.decode(sig).unwrap();
        raw[10] ^= 1;
        let flipped = format!("{signed}.{}", URL_SAFE_NO_PAD.encode(&raw));
        assert!(matches!(
            f.check(&flipped, "agentorange"),
            Err(Reject::BadSignature { .. })
        ));

        // Claims changed after signing.
        let mut claims = Fixture::claims();
        claims["sub"] = json!("system:serviceaccount:ao-acme:other");
        let (header, _) = signed.split_once('.').unwrap();
        let swapped = format!("{header}.{}.{sig}", b64(&claims));
        assert!(matches!(
            f.check(&swapped, "default"),
            Err(Reject::BadSignature { .. })
        ));

        // Empty or truncated signature.
        for s in ["", &sig[..sig.len() - 4]] {
            let t = format!("{signed}.{s}");
            assert!(matches!(
                f.check(&t, "agentorange"),
                Err(Reject::BadSignature { .. })
            ));
        }
    }

    #[test]
    fn rejects_malformed_tokens() {
        let f = Fixture::new();
        let token = f.key.token(&Fixture::claims());
        let five_parts = format!("{token}.a.b");
        let padded = format!("{token}=");
        let bad_header = format!(
            "{}.{}",
            b64(&json!("just a string")),
            token.split_once('.').unwrap().1
        );
        let crit = f.key.sign(
            &json!({"alg": "ES384", "kid": "kid-1", "crit": ["exp"], "exp": 1}),
            &Fixture::claims(),
        );
        let not_object = f
            .key
            .sign(&json!({"alg": "ES384", "kid": "kid-1"}), &json!([1, 2]));
        for (t, want) in [
            ("", "not a compact JWS"),
            ("secret-password", "not a compact JWS"),
            ("a.b", "not a compact JWS"),
            (five_parts.as_str(), "not a compact JWS"),
            ("!!.e30.", "header is not base64url JSON"),
            (bad_header.as_str(), "header is not base64url JSON"),
            (padded.as_str(), "signature is not base64url"),
            (not_object.as_str(), "payload is not base64url JSON"),
        ] {
            match f.check(t, "agentorange") {
                Err(Reject::Malformed(why)) => assert!(why.contains(want), "{t:?}: {why}"),
                other => panic!("{t:?}: got {other:?}"),
            }
        }
        assert_eq!(f.check(&crit, "agentorange"), Err(Reject::CriticalHeader));
        let huge = "a".repeat(MAX_TOKEN_LEN + 1);
        assert_eq!(
            f.check(&huge, "agentorange"),
            Err(Reject::TooLong(MAX_TOKEN_LEN + 1))
        );
    }

    #[test]
    fn rejects_everything_until_keys_are_fetched() {
        let f = Fixture::new();
        let token = f.key.token(&Fixture::claims());
        assert_eq!(
            verify(&f.cfg, None, &token, "agentorange", NOW),
            Err(Reject::NoKeys)
        );
    }

    #[test]
    fn log_messages_never_contain_the_token() {
        let f = Fixture::new();
        let token = f.key.token(&Fixture::claims());
        let sig = token.rsplit_once('.').unwrap().1;
        for user in ["default", "admin"] {
            let msg = f.check(&token, user).unwrap_err().to_string();
            assert!(msg.contains(SUB), "{msg}");
            assert!(!msg.contains(sig) && !msg.contains(&token[..20]), "{msg}");
        }
        // Attacker-controlled strings are escaped and clipped.
        let long = format!("evil\n{}", "x".repeat(500));
        let msg = Reject::UnknownKid(long).to_string();
        assert!(!msg.contains('\n') && msg.len() < 200, "{msg}");
    }
}
