//! valkey-oidc: a Valkey module that authenticates clients with an OpenID
//! Connect token, such as a Kubernetes ServiceAccount token, sent as the
//! AUTH password.
//!
//! The module registers one auth callback. It answers every AUTH and
//! HELLO AUTH itself, accepting a token only if it verifies and maps to the
//! requested ACL user, and denying everything else, so ordinary ACL
//! passwords never work while it is loaded. Tokens are verified against a
//! cached JWKS that a background thread keeps fresh (see `cache`).

mod cache;
pub mod config;
mod fetch;
pub mod jwks;
#[cfg(any(test, feature = "mint"))]
pub mod mint;
pub mod token;

use std::fmt::Display;
use std::os::raw::c_int;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use valkey_module::logging::{log_notice, log_verbose, log_warning};
use valkey_module::{
    AUTH_HANDLED, BlockedClient, Context, Status, ValkeyError, ValkeyString, raw, valkey_module,
};

use crate::cache::Cache;
use crate::config::Config;
use crate::fetch::Fetcher;
use crate::jwks::KeySet;
use crate::token::{Quoted, Reject};

/// Minimum gap between JWKS fetches. An unknown `kid` triggers an early
/// refetch at most this often.
const REFETCH_COOLDOWN: Duration = Duration::from_secs(30);

struct Module {
    config: Config,
    /// Waiters are clients blocked on an unknown-`kid` refetch.
    cache: Arc<Cache<BlockedClient<()>>>,
}

static MODULE: std::sync::OnceLock<Module> = std::sync::OnceLock::new();

/// Every rejected AUTH gets this same reply; the reason goes to the log.
fn deny() -> Result<c_int, ValkeyError> {
    Err(ValkeyError::Str("-WRONGPASS token rejected"))
}

/// Which attempt at an AUTH this is.
#[derive(PartialEq, Eq)]
enum Attempt {
    /// Straight from the AUTH or HELLO command.
    First,
    /// After the client was blocked for a JWKS refetch.
    AfterRefetch,
}

/// The auth callback. Never returns `AUTH_NOT_HANDLED`: an AUTH this module
/// doesn't accept is denied, rather than passed on to ACL password checks.
fn auth(
    ctx: &Context,
    username: ValkeyString,
    password: ValkeyString,
) -> Result<c_int, ValkeyError> {
    authenticate(ctx, &username, &password, Attempt::First)
}

/// Reply callback for a client blocked by [`authenticate`]: runs once the
/// refetch has finished (or failed), and checks the token again.
fn auth_after_refetch(
    ctx: &Context,
    username: ValkeyString,
    password: ValkeyString,
    _: Option<&()>,
) -> Result<c_int, ValkeyError> {
    authenticate(ctx, &username, &password, Attempt::AfterRefetch)
}

fn authenticate(
    ctx: &Context,
    username: &ValkeyString,
    password: &ValkeyString,
    attempt: Attempt,
) -> Result<c_int, ValkeyError> {
    let user = username.to_string_lossy();
    let denied = |why: &dyn Display| {
        ctx.log_warning(&format!("rejected AUTH as user {}: {why}", Quoted(&user)));
        deny()
    };
    let Some(m) = MODULE.get() else {
        return denied(&"module is not initialised");
    };

    if m.config.require_tls
        && let Err(transport) = check_tls(ctx)
    {
        return denied(&format!("{transport} connection, and require_tls is yes"));
    }

    let Ok(token) = std::str::from_utf8(password.as_slice()) else {
        return denied(&"password is not UTF-8, so not a token");
    };
    let keys = m.cache.keys();
    match token::verify(&m.config, keys.as_deref(), token, &user, unix_now()) {
        Ok(ok) => {
            // `username` is the mapped ACL user: verify checked they match.
            if ctx.authenticate_client_with_acl_user(username) == Status::Ok {
                ctx.log_verbose(&format!(
                    "authenticated {} as ACL user {} (kid {})",
                    Quoted(&ok.sub),
                    Quoted(&ok.user),
                    Quoted(&ok.kid)
                ));
                Ok(AUTH_HANDLED)
            } else {
                denied(&format!(
                    "valid token for {}, but the ACL user doesn't exist or is off",
                    Quoted(&ok.sub)
                ))
            }
        }
        Err(Reject::UnknownKid(kid)) if attempt == Attempt::First => {
            // Maybe the issuer rotated keys: block this client until a
            // refetch finishes, then check again (auth_after_refetch).
            let blocked = m
                .cache
                .refetch_and_wait(|| ctx.block_client_on_auth(auth_after_refetch, None));
            if blocked {
                ctx.log_notice(&format!(
                    "unknown kid {}: refetching the JWKS before answering AUTH as user {}",
                    Quoted(&kid),
                    Quoted(&user)
                ));
                Ok(AUTH_HANDLED)
            } else {
                denied(&format!(
                    "unknown kid {} (the JWKS was fetched less than {}s ago)",
                    Quoted(&kid),
                    REFETCH_COOLDOWN.as_secs()
                ))
            }
        }
        Err(reject) => {
            if reject == Reject::NoKeys {
                m.cache.refetch_soon();
            }
            denied(&reject)
        }
    }
}

/// Ok for a TLS connection; otherwise names the kind of connection.
/// Unix-socket connections are not TLS, so they are refused too: a token is
/// a bearer credential, and the socket's file permissions are the only
/// thing between it and other local users.
fn check_tls(ctx: &Context) -> Result<(), &'static str> {
    let info = ctx.get_client_info().map_err(|_| "unidentifiable")?;
    if info.flags & u64::from(raw::REDISMODULE_CLIENTINFO_FLAG_SSL) != 0 {
        Ok(())
    } else if info.flags & u64::from(raw::REDISMODULE_CLIENTINFO_FLAG_UNIXSOCKET) != 0 {
        Err("unix-socket")
    } else {
        Err("plaintext TCP")
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Module load: parse arguments, then start the refresher thread. Any error
/// fails the load. Runs on the main thread, so does no network I/O.
fn init(ctx: &Context, args: &[ValkeyString]) -> Status {
    match start(args) {
        Ok(summary) => {
            ctx.log_notice(&summary);
            Status::Ok
        }
        Err(e) => {
            ctx.log_warning(&format!("not loaded: {e}"));
            Status::Err
        }
    }
}

fn start(args: &[ValkeyString]) -> Result<String, String> {
    let args = args
        .iter()
        .map(|a| a.try_as_str().map(String::from))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "arguments must be UTF-8")?;
    let config = Config::parse(&args)?;
    let fetcher = Fetcher::new(&config.issuer, config.ca_file.as_deref())?;
    let cache = Cache::new(config.jwks_refresh, REFETCH_COOLDOWN);

    let mut users: Vec<_> = config.map.values().map(String::as_str).collect();
    users.sort_unstable();
    users.dedup();
    let summary = format!(
        "loaded: issuer {}, audience {}, {} subject(s) mapped to ACL user(s) {}, require_tls {}",
        config.issuer,
        config.audience,
        config.map.len(),
        users.join(","),
        if config.require_tls { "yes" } else { "no" },
    );

    MODULE
        .set(Module {
            config,
            cache: cache.clone(),
        })
        .map_err(|_| "already loaded")?;
    let mut last = String::new();
    cache
        .spawn(Box::new(move || fetch_and_log(&fetcher, &mut last)))
        .map_err(|e| format!("starting the JWKS refresher thread: {e}"))?;
    Ok(summary)
}

/// One fetch on the refresher thread. Logs at notice level when the key set
/// changes, so a steady refresh stays quiet.
fn fetch_and_log(fetcher: &Fetcher, last: &mut String) -> Result<KeySet, String> {
    match fetcher.fetch() {
        Ok((keys, warnings)) => {
            let mut report = format!(
                "<oidc> JWKS has {} key(s): {}",
                keys.len(),
                keys.kids().join(", ")
            );
            for w in warnings {
                report.push_str(&format!("; {w}"));
            }
            if *last != report {
                log_notice(&report);
                *last = report;
            } else {
                log_verbose(&report);
            }
            Ok(keys)
        }
        Err(e) => {
            log_warning(format!("<oidc> fetching discovery/JWKS failed: {e}"));
            last.clear();
            Err(e)
        }
    }
}

/// The module can't be unloaded: the refresher thread runs code from it.
fn deinit(ctx: &Context) -> Status {
    ctx.log_warning("this module can't be unloaded; restart the server to remove it");
    Status::Err
}

valkey_module! {
    name: "oidc",
    version: 1,
    // The module allocates little, mostly on its own thread; the system
    // allocator also lets the unit tests and the mint tool run without
    // a server.
    allocator: (std::alloc::System, std::alloc::System),
    data_types: [],
    init: init,
    deinit: deinit,
    auth: [auth],
    commands: [],
}
