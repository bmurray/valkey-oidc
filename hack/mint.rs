//! Test issuer tool for hack/integration.sh: generates signing keys, builds
//! a JWKS, and mints tokens. Keys are throwaway files in a temp directory.
//!
//!   mint keygen <ES256|ES384|EdDSA> <kid> <dir>   writes <dir>/<kid>.pk8 and <dir>/<kid>.jwk
//!   mint jwks <dir>                               prints {"keys": [every <dir>/*.jwk]}
//!   mint token <alg> <kid> <dir> <claims> [hdr]   prints a token; hdr replaces the header
//!   mint tamper <token>                           flips one bit of the signature

use std::path::Path;
use std::{env, fs, process};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use valkey_oidc::jwks::Alg;
use valkey_oidc::mint::SigningKey;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Err(e) = run(&args) {
        eprintln!("mint: {e}");
        process::exit(1);
    }
}

fn run(args: &[&str]) -> Result<(), String> {
    match args {
        ["keygen", alg, kid, dir] => {
            let key = SigningKey::generate(parse_alg(alg)?, kid)?;
            let dir = Path::new(dir);
            write(&dir.join(format!("{kid}.pk8")), key.pkcs8())?;
            write(
                &dir.join(format!("{kid}.jwk")),
                key.jwk().to_string().as_bytes(),
            )
        }
        ["jwks", dir] => {
            let mut keys = Vec::new();
            let mut entries: Vec<_> = fs::read_dir(dir)
                .map_err(|e| format!("{dir}: {e}"))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|x| x == "jwk"))
                .collect();
            entries.sort();
            for path in entries {
                let text = fs::read_to_string(&path).map_err(|e| format!("{path:?}: {e}"))?;
                keys.push(json(&text)?);
            }
            println!("{}", json!({ "keys": keys }));
            Ok(())
        }
        ["token", alg, kid, dir, claims, rest @ ..] => {
            let der = fs::read(Path::new(dir).join(format!("{kid}.pk8")))
                .map_err(|e| format!("reading key {kid}: {e}"))?;
            let key = SigningKey::from_pkcs8(parse_alg(alg)?, kid, &der)?;
            let claims = json(claims)?;
            let token = match rest {
                [] => key.token(&claims),
                [header] => key.sign(&json(header)?, &claims),
                _ => return Err("too many arguments".into()),
            };
            println!("{token}");
            Ok(())
        }
        ["tamper", token] => {
            let (signed, sig) = token.rsplit_once('.').ok_or("not a JWS")?;
            let mut raw = URL_SAFE_NO_PAD
                .decode(sig)
                .map_err(|_| "bad signature encoding")?;
            *raw.first_mut().ok_or("empty signature")? ^= 1;
            println!("{signed}.{}", URL_SAFE_NO_PAD.encode(raw));
            Ok(())
        }
        _ => Err("usage: mint keygen|jwks|token|tamper ... (see hack/mint.rs)".into()),
    }
}

fn parse_alg(name: &str) -> Result<Alg, String> {
    Alg::from_name(name).ok_or_else(|| format!("unsupported alg {name}"))
}

fn json(text: &str) -> Result<Value, String> {
    serde_json::from_str(text).map_err(|e| format!("bad JSON {text:?}: {e}"))
}

fn write(path: &Path, data: &[u8]) -> Result<(), String> {
    fs::write(path, data).map_err(|e| format!("{}: {e}", path.display()))
}
