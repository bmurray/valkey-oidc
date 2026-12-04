# valkey-oidc

**valkey-oidc** is a [Valkey](https://valkey.io) module that authenticates
clients with an OpenID Connect (OIDC) token, such as a Kubernetes
ServiceAccount token, sent as the `AUTH` password. The token is verified
locally against the issuer's published signing keys (JWKS) and mapped to an
ACL user. There is no interactive login flow, which suits machine
identities.

It is the Valkey counterpart of [pam_oidc](https://github.com/bmurray/pam_oidc),
which does the same for MariaDB and PostgreSQL through PAM, and keeps its
semantics (issuer, audience, `not_before`), but it is new code written in
Rust, not a port. It is not affiliated with or endorsed by the Valkey project.
Copyright 2026 Brian Murray, under the BSD 3-Clause License ([LICENSE](LICENSE)).
It is built on [valkeymodule-rs](https://github.com/valkey-io/valkeymodule-rs)
(BSD 3-Clause).

## How it works

A client authenticates with either of:

```
AUTH <acl-user> <token>
HELLO 3 AUTH <acl-user> <token>
```

The module answers **every** `AUTH` and `HELLO ... AUTH` itself. It accepts
only if all of these hold, and denies everything else:

- the connection is TLS (unless `require_tls no`; see [Threat model](#threat-model-and-limits));
- the password is a compact JWS whose header `alg` is one the issuer's discovery
  document lists (`id_token_signing_alg_values_supported`) and that fits the
  key's type, and whose `kid` is in the cached JWKS;
- the signature verifies;
- `iss` equals the configured issuer exactly;
- `aud` (a string or an array) contains the configured audience;
- `exp` is later than now minus the leeway, and `nbf`, if present, is no later
  than now plus the leeway;
- `iat` is not before `not_before`, if that is set;
- `sub` is mapped, and the ACL user it maps to is the one the client asked for.

Then the client is logged in as that ACL user, with that user's ACL rules.

`alg: none` and the HMAC algorithms (`HS256` ...) are never accepted; the
module only implements ES256, ES384, RS256/384/512, PS256/384/512 and EdDSA
(Ed25519), and only those of them that discovery lists. A Kubernetes cluster
with an ES384 ServiceAccount key lists just `ES384`.

**No password fallback.** A Valkey auth callback can pass an `AUTH` on to the
normal ACL password check. This one never does: while the module is loaded,
ACL passwords don't work for any user, and every rejected `AUTH` gets the same
reply, `WRONGPASS token rejected`. The reason goes to the server log (see
[When a login fails](#when-a-login-fails)).

**No network I/O on Valkey's main thread.** A background thread fetches the
discovery document at `<issuer>/.well-known/openid-configuration` (whose
`issuer` must match the configured one exactly), then the JWKS at its
`jwks_uri`, at load and every `jwks_refresh_seconds`. Verification against the
cached keys happens inline in the `AUTH` command. If a token names a `kid` the
cache doesn't have, perhaps because the issuer rotated keys, the client is
blocked while the thread refetches, and the token is checked again when it
finishes. These early refetches happen at most once every 30 seconds, and
clients that arrive while one is running share it; within the 30 seconds an
unknown `kid` is denied straight away. Until the first fetch succeeds, every
`AUTH` is denied. If a later fetch fails, the module keeps the keys it has
and retries every 30 seconds.

## Threat model and limits

The token is a **bearer credential**: anyone holding it can log in as the
user it maps to until it expires. So:

- **TLS is required by default.** Tokens on plaintext TCP connections are
  refused, and so are tokens on unix-socket connections: the socket's file
  permissions would be the only thing protecting them, and Valkey can't tell
  the module who is on the other end. Run Valkey with `port 0` and a
  `tls-port`, and have clients verify the server certificate.
  `require_tls no` turns the check off for both, for testing only.
- **Use a dedicated audience** (for example `valkey`), so a token minted for
  Valkey can't be replayed against the Kubernetes API or another service, and
  vice versa.
- **A token stays valid until its `exp`, even if its pod is deleted.** The
  module verifies signatures offline and never calls the Kubernetes
  TokenReview API, so it can't see that a bound token's pod or ServiceAccount
  is gone. Keep token lifetimes short (projected tokens default to one hour).
- **`not_before` is the revocation switch.** Set it to the current time and
  restart Valkey to reject every token issued before then, for example after a
  token leaks. Clients holding older tokens fail until they get new ones;
  restart their pods to make the kubelet issue fresh tokens straight away.
  Module arguments are read only at load, so changing any of them means a
  restart.
- **Tokens are checked at `AUTH` only.** An authenticated connection stays
  authenticated after its token expires, as with database logins. Clients
  should read a fresh token for every new connection.
- **Whoever controls the issuer's JWKS can mint tokens**: the Kubernetes
  API server's signing key, the server that publishes the JWKS, and any CA
  trusted to vouch for it (Mozilla's roots, built in, plus `ca_file`). A key
  removed from the JWKS stops working at the next successful refresh, so up
  to `jwks_refresh_seconds` later, or longer if the issuer is unreachable.
- **Every user needs a token, including operators.** Password `AUTH` is gone
  for everyone, so `valkey-cli` needs a token too, and health checks that
  authenticate won't work (use TCP probes). Replication and Sentinel, which
  authenticate with `masterauth` / `masteruser` passwords, don't work with the
  module loaded; it is meant for standalone instances such as one cache per
  tenant. To get in without a token, restart Valkey without the module.
- **Failures are generic to the client** and specific in the log. The log
  names the requested user, the token's `sub` and `kid` and the reason, but
  never the token. Valkey's `ACL LOG` also records each failed `AUTH` by user.
- **The module can't be unloaded** (`MODULE UNLOAD` is refused), because its
  refresher thread runs module code. Restart Valkey to remove it.

## Configuration

Module arguments are `key value` pairs after the module path in `loadmodule`.
Bad, missing or unknown arguments fail the module load, with the reason in the
server log (and Valkey refuses to start if the module is in its config file).

| Argument | Default | Meaning |
|---|---|---|
| `issuer` | required | The issuer URL, `https://` only. Tokens' `iss` must equal it exactly, and discovery is fetched from `<issuer>/.well-known/openid-configuration`. |
| `audience` | required | Tokens' `aud` must contain this value. |
| `map <sub>=<acl-user>` | required, repeatable | A token with this `sub` may authenticate as this ACL user, and only as this one. Unmapped subjects are refused. Split at the last `=`, so ACL user names can't contain one. Several subjects may map to the same user. |
| `not_before` | none | Reject tokens issued (`iat`) before this time, and tokens without `iat`. An RFC 3339 timestamp (`2026-12-04T00:00:00Z`) or Unix seconds. Unrelated to the `nbf` claim, which is always enforced. |
| `require_tls` | `yes` | `yes` or `no`. With `yes`, tokens on plaintext TCP and unix-socket connections are refused. |
| `jwks_refresh_seconds` | `600` | How often discovery and the JWKS are refetched, 30 to 86400. |
| `leeway_seconds` | `30` | Allowed clock skew for `exp` and `nbf`, 0 to 300. |
| `ca_file` | none | A PEM bundle of extra CAs to trust when fetching discovery and the JWKS, on top of Mozilla's roots (built in, so the image needs no CA bundle). Read at load; a missing or empty file fails the load. |

A bare `AUTH <token>` arrives as user `default`, so it is refused unless a
subject is explicitly mapped to `default`.

### Example valkey.conf

For tenant namespace `ao-acme`, whose `agentorange` ServiceAccount should be
the only client:

```
# TLS only.
port 0
tls-port 6379
tls-cert-file /tls/tls.crt
tls-key-file /tls/tls.key
tls-ca-cert-file /tls/ca.crt
tls-auth-clients no

# Nobody gets in without a token. agentorange has no password (resetpass,
# not nopass), so only the module can log it in.
user default off
user agentorange on resetpass ~* &* +@all -@admin

loadmodule /usr/lib/valkey/modules/libvalkey_oidc.so issuer https://oidc.bmurray.ca audience valkey map system:serviceaccount:ao-acme:agentorange=agentorange
```

## Kubernetes

The cluster's ServiceAccount issuer must publish its discovery document and
JWKS at an HTTPS URL Valkey can reach (`--service-account-issuer` and
`--service-account-jwks-uri` on the API server; managed clusters publish one
already). Clients mount a projected token with the `valkey` audience and
re-read it on every new connection, because the kubelet rotates it.

The Valkey side: a cert-manager Certificate (ECDSA P-384) for TLS, the config
above in a ConfigMap, and TCP probes, since an unauthenticated client can't
even `PING`.

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: valkey-tls, namespace: ao-acme }
spec:
  secretName: valkey-tls
  issuerRef: { kind: ClusterIssuer, name: internal-ca }
  dnsNames: [valkey.ao-acme.svc, valkey.ao-acme.svc.cluster.local]
  privateKey: { algorithm: ECDSA, size: 384, rotationPolicy: Always }
---
apiVersion: apps/v1
kind: StatefulSet
metadata: { name: valkey, namespace: ao-acme }
spec:
  serviceName: valkey
  replicas: 1
  selector: { matchLabels: { app: valkey } }
  template:
    metadata: { labels: { app: valkey } }
    spec:
      containers:
        - name: valkey
          image: ghcr.io/bmurray/valkey-oidc:<tag>
          args: [valkey-server, /etc/valkey/valkey.conf]
          ports: [{ name: valkey, containerPort: 6379 }]
          readinessProbe: { tcpSocket: { port: valkey }, periodSeconds: 5 }
          livenessProbe: { tcpSocket: { port: valkey }, periodSeconds: 10, failureThreshold: 6 }
          volumeMounts:
            - { name: config, mountPath: /etc/valkey, readOnly: true }
            - { name: tls, mountPath: /tls, readOnly: true }
            - { name: data, mountPath: /data }
      volumes:
        - { name: config, configMap: { name: valkey-config } }  # valkey.conf from above
        - { name: tls, secret: { secretName: valkey-tls } }
  volumeClaimTemplates:
    - metadata: { name: data }
      spec: { accessModes: [ReadWriteOnce], resources: { requests: { storage: 1Gi } } }
```

The client side, in the same namespace:

```yaml
spec:
  serviceAccountName: agentorange
  containers:
    - name: app
      volumeMounts:
        - { name: valkey-token, mountPath: /var/run/secrets/valkey, readOnly: true }
  volumes:
    - name: valkey-token
      projected:
        sources:
          - serviceAccountToken:
              audience: valkey
              expirationSeconds: 3600
              path: token
```

and it connects with `AUTH agentorange <contents of /var/run/secrets/valkey/token>`
over TLS. With [go-redis](https://github.com/redis/go-redis), for example, a
credentials provider runs for every new connection:

```go
rdb := redis.NewClient(&redis.Options{
	Addr:      "valkey.ao-acme.svc:6379",
	TLSConfig: &tls.Config{RootCAs: caPool, ServerName: "valkey.ao-acme.svc"},
	CredentialsProvider: func() (string, string) {
		tok, _ := os.ReadFile("/var/run/secrets/valkey/token")
		return "agentorange", strings.TrimSpace(string(tok))
	},
})
```

### With a stock Valkey image

To keep running the unmodified `valkey/valkey` image, deliver the module with
the init-container image `ghcr.io/bmurray/valkey-oidc-module:<tag>`, built from
[`Dockerfile.module`](Dockerfile.module). Its default command copies
`libvalkey_oidc.so` into `/opt/valkey-oidc` and exits; share that directory
through an `emptyDir`:

```yaml
spec:
  initContainers:
    - name: valkey-oidc
      image: ghcr.io/bmurray/valkey-oidc-module:<tag>
      volumeMounts: [{ name: valkey-oidc, mountPath: /opt/valkey-oidc }]
  containers:
    - name: valkey
      image: valkey/valkey:8.1   # unmodified
      volumeMounts: [{ name: valkey-oidc, mountPath: /opt/valkey-oidc, readOnly: true }]
  volumes:
    - { name: valkey-oidc, emptyDir: {} }
```

and `loadmodule /opt/valkey-oidc/libvalkey_oidc.so ...`. The module needs a
glibc-based image with glibc 2.36 or newer (Debian 12 or later, which the
official images are); musl (Alpine) images are not supported. It needs no CA
bundle. Pin both images by digest in production.

## When a login fails

The client always sees `WRONGPASS token rejected`. The server log says why,
in lines like `<oidc> rejected AUTH as user "agentorange": <reason>`:

| Reason in the log | Meaning |
|---|---|
| `plaintext TCP connection, and require_tls is yes` | Connect over TLS. |
| `malformed token: not a compact JWS ...` | The password isn't a JWT (wrong file, or an old static password). |
| `wrong audience ["kubernetes"] (sub ...)` | Token minted for another audience. Fix the projected token's `audience`. |
| `token expired at ... (sub ...)` | Stale token. Read the token file at connect time. |
| `subject "system:serviceaccount:ns:sa" is not mapped` | No `map` for this ServiceAccount: a token from another namespace or account. |
| `subject ... maps to user "agentorange", but the client asked for "default"` | Log in as the mapped user; `AUTH <token>` alone means user `default`. |
| `unknown kid "..." (the JWKS was fetched less than 30s ago)` | A key the module hasn't seen yet; retry in 30 seconds. |
| `the issuer's JWKS has not been fetched yet` | Look for `<oidc> fetching discovery/JWKS failed` lines: network, DNS or CA trouble. |
| `token issued at ..., before not_before ...` | Revoked by `not_before`. Restart the client pod for a fresh token. |
| `valid token for ..., but the ACL user doesn't exist or is off` | Add the ACL user, or turn it `on`. |

Successful logins are logged at `verbose` level. When the JWKS changes, the
module logs its key ids at `notice` level (`<oidc> JWKS has 1 key(s): ...`).

## Development

Everything builds in Docker; the host needs only Docker and make.

```
make test          # rustfmt, clippy and the unit tests
make image         # ghcr.io/bmurray/valkey-oidc:dev and ghcr.io/bmurray/valkey-oidc-module:dev
make integration   # builds the image, then runs hack/integration.sh against it
```

The verification rules live in a pure function (`token::verify`), and the
unit tests drive it with keys generated at test time. The integration test
([`hack/integration.sh`](hack/integration.sh)) starts a throwaway HTTPS
issuer ([`hack/issuer.py`](hack/issuer.py)) with its own CA (passed to the
module as `ca_file`), starts Valkey with TLS and the module, mints tokens with
[`hack/mint.rs`](hack/mint.rs), and checks the accept and deny cases end to
end, including a key rotation picked up through the refetch path. It
generates every key at run time and removes everything when it exits.

The module is built on Debian 12 (glibc 2.36) with the Rust toolchain pinned
in [`rust-toolchain.toml`](rust-toolchain.toml); the runtime image is the
official Valkey 8.1 image, pinned by digest.
