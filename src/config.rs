//! Module arguments.
//!
//! `loadmodule /path/libvalkey_oidc.so key value [key value ...]`. Every
//! problem is reported as a message for the server log, and fails the load.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Validated module configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Expected `iss`, compared exactly. Discovery is fetched from
    /// `<issuer>/.well-known/openid-configuration`.
    pub issuer: String,
    /// A token's `aud` must contain this value.
    pub audience: String,
    /// Token subject (`sub`) to the ACL user it may authenticate as.
    pub map: HashMap<String, String>,
    /// Reject tokens issued (`iat`) before this Unix time.
    pub not_before: Option<i64>,
    /// Accept tokens only on TLS connections.
    pub require_tls: bool,
    /// How often the discovery document and JWKS are refetched.
    pub jwks_refresh: Duration,
    /// Allowed clock skew, in seconds, for `exp` and `nbf`.
    pub leeway: i64,
    /// Extra PEM CA bundle trusted when fetching discovery and the JWKS.
    pub ca_file: Option<PathBuf>,
}

pub const DEFAULT_JWKS_REFRESH_SECONDS: u64 = 600;
pub const DEFAULT_LEEWAY_SECONDS: i64 = 30;

impl Config {
    /// Parses `key value` pairs. `map` may repeat; every other key may appear
    /// at most once.
    pub fn parse(args: &[String]) -> Result<Config, String> {
        if !args.len().is_multiple_of(2) {
            return Err(format!(
                "arguments must be `key value` pairs; `{}` has no value",
                args[args.len() - 1]
            ));
        }

        let mut issuer = None;
        let mut audience = None;
        let mut map = HashMap::new();
        let mut not_before = None;
        let mut require_tls = None;
        let mut jwks_refresh = None;
        let mut leeway = None;
        let mut ca_file = None;

        for [key, value] in args.as_chunks::<2>().0 {
            let (key, value) = (key.as_str(), value.as_str());
            match key {
                "issuer" => set_once(&mut issuer, key, parse_issuer(value)?)?,
                "audience" => {
                    if value.is_empty() {
                        return Err("audience must not be empty".into());
                    }
                    set_once(&mut audience, key, value.to_string())?
                }
                "map" => {
                    let (sub, user) = parse_mapping(value)?;
                    if map.insert(sub.clone(), user).is_some() {
                        return Err(format!("map: subject `{sub}` is mapped more than once"));
                    }
                }
                "not_before" => set_once(&mut not_before, key, parse_time(value)?)?,
                "require_tls" => {
                    let v = match value {
                        "yes" => true,
                        "no" => false,
                        _ => return Err(format!("require_tls must be yes or no, got `{value}`")),
                    };
                    set_once(&mut require_tls, key, v)?
                }
                "jwks_refresh_seconds" => {
                    let secs = parse_int(key, value, 30, 86_400)?;
                    set_once(&mut jwks_refresh, key, Duration::from_secs(secs as u64))?
                }
                "leeway_seconds" => set_once(&mut leeway, key, parse_int(key, value, 0, 300)?)?,
                "ca_file" => {
                    if value.is_empty() {
                        return Err("ca_file must not be empty".into());
                    }
                    set_once(&mut ca_file, key, PathBuf::from(value))?
                }
                _ => return Err(format!("unknown argument `{key}`")),
            }
        }

        if map.is_empty() {
            return Err("at least one `map <sub>=<acl-user>` is required".into());
        }
        Ok(Config {
            issuer: issuer.ok_or("issuer is required")?,
            audience: audience.ok_or("audience is required")?,
            map,
            not_before,
            require_tls: require_tls.unwrap_or(true),
            jwks_refresh: jwks_refresh.unwrap_or(Duration::from_secs(DEFAULT_JWKS_REFRESH_SECONDS)),
            leeway: leeway.unwrap_or(DEFAULT_LEEWAY_SECONDS),
            ca_file,
        })
    }
}

fn set_once<T>(slot: &mut Option<T>, key: &str, value: T) -> Result<(), String> {
    if slot.replace(value).is_some() {
        return Err(format!("`{key}` given more than once"));
    }
    Ok(())
}

/// The issuer must be an https URL: the JWKS it leads to is the trust root.
fn parse_issuer(value: &str) -> Result<String, String> {
    let rest = value
        .strip_prefix("https://")
        .ok_or_else(|| format!("issuer must be an https:// URL, got `{value}`"))?;
    if rest.is_empty() || rest.starts_with('/') || rest.contains(['?', '#']) {
        return Err(format!("issuer `{value}` is not a valid issuer URL"));
    }
    Ok(value.to_string())
}

/// `<sub>=<acl-user>`. Splits at the last `=`, so a subject may contain `=`
/// but an ACL user name may not.
fn parse_mapping(value: &str) -> Result<(String, String), String> {
    match value.rsplit_once('=') {
        Some((sub, user)) if !sub.is_empty() && !user.is_empty() => {
            Ok((sub.to_string(), user.to_string()))
        }
        _ => Err(format!("map must be `<sub>=<acl-user>`, got `{value}`")),
    }
}

fn parse_int(key: &str, value: &str, min: i64, max: i64) -> Result<i64, String> {
    match value.parse::<i64>() {
        Ok(n) if (min..=max).contains(&n) => Ok(n),
        _ => Err(format!(
            "{key} must be an integer from {min} to {max}, got `{value}`"
        )),
    }
}

/// An RFC 3339 timestamp or Unix seconds, as in pam_oidc.
fn parse_time(value: &str) -> Result<i64, String> {
    if let Ok(secs) = value.parse::<i64>() {
        return Ok(secs);
    }
    OffsetDateTime::parse(value, &Rfc3339)
        .map(|t| t.unix_timestamp())
        .map_err(|_| {
            format!("not_before: want an RFC 3339 timestamp or Unix seconds, got `{value}`")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    const BASE: &str = "issuer https://oidc.example.com audience valkey \
                        map system:serviceaccount:ns:agentorange=agentorange";

    #[test]
    fn minimal_config_gets_defaults() {
        let c = Config::parse(&args(BASE)).unwrap();
        assert_eq!(c.issuer, "https://oidc.example.com");
        assert_eq!(c.audience, "valkey");
        assert_eq!(c.map["system:serviceaccount:ns:agentorange"], "agentorange");
        assert!(c.require_tls);
        assert_eq!(c.jwks_refresh, Duration::from_secs(600));
        assert_eq!(c.leeway, 30);
        assert_eq!(c.not_before, None);
        assert_eq!(c.ca_file, None);
    }

    #[test]
    fn all_options() {
        let c = Config::parse(&args(&format!(
            "{BASE} map a=b require_tls no jwks_refresh_seconds 60 leeway_seconds 0 \
             ca_file /etc/ca.pem not_before 2026-11-15T00:00:00Z"
        )))
        .unwrap();
        assert_eq!(c.map.len(), 2);
        assert!(!c.require_tls);
        assert_eq!(c.jwks_refresh, Duration::from_secs(60));
        assert_eq!(c.leeway, 0);
        assert_eq!(c.ca_file, Some(PathBuf::from("/etc/ca.pem")));
        assert_eq!(c.not_before, Some(1_794_700_800));
    }

    #[test]
    fn not_before_accepts_unix_seconds_and_offsets() {
        let c = Config::parse(&args(&format!("{BASE} not_before 1794700800"))).unwrap();
        assert_eq!(c.not_before, Some(1_794_700_800));
        let c = Config::parse(&args(&format!(
            "{BASE} not_before 2026-11-14T17:00:00-07:00"
        )))
        .unwrap();
        assert_eq!(c.not_before, Some(1_794_700_800));
    }

    #[test]
    fn mapping_splits_at_last_equals() {
        assert_eq!(parse_mapping("a=b=c").unwrap(), ("a=b".into(), "c".into()));
    }

    #[test]
    fn rejects_bad_arguments() {
        for (bad, why) in [
            ("", "map"),
            ("issuer https://x audience valkey", "map"),
            ("audience valkey map a=b", "issuer is required"),
            ("issuer https://x map a=b", "audience is required"),
            ("issuer http://x audience v map a=b", "https://"),
            ("issuer https:// audience v map a=b", "not a valid"),
            ("issuer https://x?q audience v map a=b", "not a valid"),
            (&format!("{BASE} issuer https://y"), "more than once"),
            (
                &format!("{BASE} map system:serviceaccount:ns:agentorange=x"),
                "more than once",
            ),
            (&format!("{BASE} map nouser"), "map must be"),
            (&format!("{BASE} map =user"), "map must be"),
            (&format!("{BASE} map sub="), "map must be"),
            (&format!("{BASE} require_tls maybe"), "yes or no"),
            (
                &format!("{BASE} jwks_refresh_seconds 5"),
                "from 30 to 86400",
            ),
            (
                &format!("{BASE} jwks_refresh_seconds ten"),
                "from 30 to 86400",
            ),
            (&format!("{BASE} leeway_seconds -1"), "from 0 to 300"),
            (&format!("{BASE} not_before yesterday"), "RFC 3339"),
            (&format!("{BASE} bogus 1"), "unknown argument `bogus`"),
            (&format!("{BASE} leeway_seconds"), "has no value"),
        ] {
            let err = Config::parse(&args(bad)).unwrap_err();
            assert!(err.contains(why), "{bad:?}: got {err:?}, want {why:?}");
        }
    }
}
