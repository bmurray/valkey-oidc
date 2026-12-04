#!/usr/bin/env bash
# Integration test: the module in a real, unmodified Valkey, against a local
# HTTPS issuer, driven by valkey-cli. The module arrives the way it does in
# Kubernetes: the init-container image under test copies it into a shared
# volume, which Valkey mounts read-only at /opt/valkey-oidc. Needs Docker, the
# init-container image, and the mint tool (both built by `make integration`).
#
#   hack/integration.sh [module-image] [mint]
#
# Everything (CA, certificates, signing keys) is generated into a temporary
# directory and removed on exit, along with the containers, volume and network.
set -euo pipefail

MODULE_IMAGE=${1:-ghcr.io/bmurray/valkey-oidc-module:dev}
MINT=$(realpath "${2:-dist/mint}")
HERE=$(dirname "$(realpath "$0")")
# The stock Valkey image the module is tested in.
VALKEY=valkey/valkey:8.1@sha256:5032c4dd7abe08d6fd9382054608183e2bf1f7e3895ef619b8784698454325f7
SO=/opt/valkey-oidc/libvalkey_oidc.so
# Python and openssl for the issuer and the certificates.
TOOLS=python:3-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

ISS=https://issuer:8443
NS=system:serviceaccount:ao-test
id=voidc-it-$$
work=$(mktemp -d)
chmod 755 "$work" # Valkey reads its config and certificates here as uid 999
cleanup() {
	docker rm -f "$id-valkey" "$id-issuer" >/dev/null 2>&1 || true
	docker network rm "$id" >/dev/null 2>&1 || true
	docker volume rm "$id-module" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT

# --- the init container: copy the module into a volume, as an emptyDir would get it
docker volume create "$id-module" >/dev/null
docker run --rm -v "$id-module:/opt/valkey-oidc" "$MODULE_IMAGE" >/dev/null
mod=(-v "$id-module:/opt/valkey-oidc:ro")

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS  $1"; }
bad() { fail=$((fail + 1)); echo "FAIL  $1"; [ -z "${2:-}" ] || printf '      %s\n' "${2//$'\n'/$'\n'      }"; }

# --- certificates: a throwaway CA, and server certs for the issuer and Valkey
docker run --rm -u "$(id -u):$(id -g)" -v "$work:/w" -w /w "$TOOLS" bash -euc '
	ec="-newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes"
	openssl req -x509 $ec -keyout ca.key -out ca.crt -days 1 -subj /CN=valkey-oidc-test-ca 2>/dev/null
	for name in issuer valkey; do
		openssl req $ec -keyout $name.key -out $name.csr -subj /CN=$name 2>/dev/null
		openssl x509 -req -in $name.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 1 \
			-out $name.crt -extfile <(printf "subjectAltName=DNS:%s,DNS:localhost\nextendedKeyUsage=serverAuth" $name) 2>/dev/null
	done
	chmod 644 *.key   # test keys; the Valkey container reads them as another uid
'

# --- issuer: discovery and a JWKS with one ES384 key, as k3s publishes
mkdir "$work/keys" "$work/issuer"
cat >"$work/issuer/discovery.json" <<EOF
{"issuer": "$ISS", "jwks_uri": "$ISS/openid/v1/jwks", "response_types_supported": ["id_token"],
 "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["ES384"]}
EOF
docker network create "$id" >/dev/null
docker run -d --name "$id-issuer" --network "$id" --network-alias issuer -u "$(id -u):$(id -g)" \
	-v "$work:/w" -v "$HERE/issuer.py:/issuer.py:ro" -v "$MINT:/usr/local/bin/mint:ro" \
	"$TOOLS" python3 -I /issuer.py /w/issuer /w/issuer.crt /w/issuer.key 8443 >/dev/null
mint() { docker exec "$id-issuer" mint "$@"; }
publish_jwks() { mint jwks /w/keys >"$work/issuer/jwks.new" && mv "$work/issuer/jwks.new" "$work/issuer/jwks.json"; }
mint keygen ES384 k1 /w/keys
publish_jwks
jwks_fetches() { docker logs "$id-issuer" 2>&1 | grep -c 'GET /openid/v1/jwks' || true; }

# --- Valkey: TLS on 6380; a plaintext port and a unix socket exist only to
# show the module refuses tokens on them.
cat >"$work/valkey.conf" <<EOF
port 6379
tls-port 6380
tls-cert-file /w/valkey.crt
tls-key-file /w/valkey.key
tls-ca-cert-file /w/ca.crt
tls-auth-clients no
unixsocket /tmp/valkey.sock
unixsocketperm 777
user default off
user agentorange on resetpass ~* &* +@all -@admin
user other on resetpass ~* &* +@all -@admin
user pwuser on >hunter2 ~* &* +@all
loadmodule $SO issuer $ISS audience valkey ca_file /w/ca.crt map $NS:agentorange=agentorange map $NS:other=other
EOF
docker run -d --name "$id-valkey" --network "$id" -v "$work:/w:ro" "${mod[@]}" "$VALKEY" valkey-server /w/valkey.conf >/dev/null

for _ in $(seq 60); do
	docker logs "$id-valkey" 2>&1 | grep -q '<oidc> JWKS has 1 key' && break
	sleep 0.5
done
loaded_at=$(date +%s)
if docker logs "$id-valkey" 2>&1 | grep -q '<oidc> JWKS has 1 key(s): k1'; then
	ok "module loaded and fetched the JWKS"
else
	bad "module loaded and fetched the JWKS" "$(docker logs "$id-valkey" 2>&1 | tail -20)"
	exit 1
fi

# --- helpers
# cli [valkey-cli connection args...] < commands
cli() { docker exec -i "$id-valkey" valkey-cli --no-raw "$@" 2>&1; }
tls() { cli --tls --cacert /w/ca.crt -h localhost -p 6380; }

now=$(date +%s)
claims() { # claims <sub> [jq-ish overrides as extra JSON members]
	printf '{"iss": "%s", "sub": "%s", "aud": ["valkey"], "iat": %d, "nbf": %d, "exp": %d%s}' \
		"$ISS" "$1" "$((now - 10))" "$((now - 10))" "$((now + 600))" "${2:+, $2}"
}
token() { mint token ES384 "${3:-k1}" /w/keys "$(claims "$1" "${2:-}")" ${4:+"$4"}; }

DENIED='(error) WRONGPASS token rejected'
NOAUTH='(error) NOAUTH Authentication required.'

# expect_ok <name> <user> <token>: AUTH works, and a write and read follow.
expect_ok() {
	local out
	out=$(printf 'AUTH %s %s\nSET it:%s yes\nGET it:%s\n' "$2" "$3" "$2" "$2" | tls)
	if [ "$out" = $'OK\nOK\n"yes"' ]; then ok "$1"; else bad "$1" "$out"; fi
}
# expect_denied <name> <auth args> [connection]: the generic denial, and
# the connection stays unauthenticated.
expect_denied() {
	local out
	out=$(printf 'AUTH %s\nGET it:x\n' "$2" | ${3:-tls})
	if [ "$out" = "$DENIED"$'\n'"$NOAUTH" ]; then ok "$1"; else bad "$1" "$out"; fi
}

good=$(token "$NS:agentorange")
all_tokens=("$good")

# Right after the first fetch, an unknown kid can't trigger a refetch.
mkdir "$work/unpublished"
mint keygen ES384 k3 /w/unpublished
early=$(mint token ES384 k3 /w/unpublished "$(claims "$NS:agentorange")")
expect_denied "unknown kid within 30s of the last fetch is denied" "agentorange $early"
if docker logs "$id-valkey" 2>&1 | grep -q 'unknown kid "k3" (the JWKS was fetched less than 30s ago)'; then
	ok "  ...and logged as rate-limited"
else
	bad "  ...and logged as rate-limited" "$(docker logs "$id-valkey" 2>&1 | tail -5)"
fi

expect_ok "valid token, mapped user" agentorange "$good"
out=$(printf 'HELLO 3 AUTH agentorange %s\nPING\n' "$good" | tls)
if [[ $out == *'"server"'* && $out == *$'\nPONG' ]]; then ok "HELLO 3 AUTH with a valid token"; else bad "HELLO 3 AUTH with a valid token" "$out"; fi
expect_ok "second subject maps to its own user" other "$(token "$NS:other")"

t=$(token "$NS:agentorange" '"aud": ["kubernetes"]'); all_tokens+=("$t")
expect_denied "wrong audience" "agentorange $t"
t=$(token "$NS:agentorange" "\"exp\": $((now - 120))"); all_tokens+=("$t")
expect_denied "expired token" "agentorange $t"
t=$(token "$NS:other"); all_tokens+=("$t")
expect_denied "wrong sub for the user (other's token as agentorange)" "agentorange $t"
expect_denied "wrong user (agentorange's token as other)" "other $good"
t=$(token "system:serviceaccount:ao-elsewhere:agentorange"); all_tokens+=("$t")
expect_denied "unknown sub (another namespace's agentorange)" "agentorange $t"
t=$(token "$NS:agentorange" "" k1 '{"alg": "none", "kid": "k1", "typ": "JWT"}'); t="${t%.*}."
all_tokens+=("$t")
expect_denied "alg none" "agentorange $t"
t=$(mint tamper "$good")
expect_denied "tampered signature" "agentorange $t"
expect_denied "plain password for a user that has one" "pwuser hunter2"
expect_denied "bare AUTH <token> (user default)" "$good"
expect_denied "AUTH default <token>" "default $good"
expect_denied "non-TLS connection" "agentorange $good" "cli -h localhost -p 6379"
expect_denied "unix-socket connection" "agentorange $good" "cli -s /tmp/valkey.sock"
out=$(printf 'HELLO 3 AUTH pwuser hunter2\n' | tls)
if [ "$out" = "$DENIED" ]; then ok "HELLO AUTH with a plain password"; else bad "HELLO AUTH with a plain password" "$out"; fi

# --- key rotation: publish k2, then use it once the 30s cooldown is over.
mint keygen ES384 k2 /w/keys
publish_jwks
before=$(jwks_fetches)
wait=$((loaded_at + 31 - $(date +%s)))
[ "$wait" -le 0 ] || { echo "      (waiting ${wait}s for the refetch cooldown)"; sleep "$wait"; }
rotated=$(token "$NS:agentorange" "" k2); all_tokens+=("$rotated")
expect_ok "rotated key (new kid) accepted via refetch" agentorange "$rotated"
refetch_logged() { docker logs "$id-valkey" 2>&1 | grep -q 'unknown kid "k2": refetching the JWKS'; }
for _ in $(seq 25); do # docker logs can lag a few seconds, for both containers
	after=$(jwks_fetches)
	[ "$after" -gt "$before" ] && refetch_logged && break
	sleep 0.2
done
if [ "$after" -eq $((before + 1)) ] && refetch_logged; then
	ok "  ...after blocking the client for one JWKS refetch"
else
	bad "  ...after blocking the client for one JWKS refetch" \
		"JWKS fetches before $before, after $after; refetch logged: $(refetch_logged && echo yes || echo no)"$'\n'"$(docker logs "$id-issuer" 2>&1 | tail -5)"
fi
expect_ok "original key still accepted" agentorange "$good"

# --- bad module arguments fail the load, and Valkey with it
badload() { # badload <name> <expected log text> <module args...>
	local name=$1 want=$2 out
	shift 2
	if out=$(docker run --rm "${mod[@]}" "$VALKEY" valkey-server --port 0 \
		--loadmodule "$SO" "$@" 2>&1); then
		bad "$name" "Valkey started"
	elif [[ $out == *"$want"* && $out == *"Module $SO initialization failed"* ]]; then
		ok "$name"
	else
		bad "$name" "$out"
	fi
}
badload "load fails without map" "<oidc> not loaded: at least one \`map <sub>=<acl-user>\` is required" \
	issuer "$ISS" audience valkey
badload "load fails with an http issuer" "issuer must be an https:// URL" \
	issuer http://issuer audience valkey map a=b
badload "load fails with an unknown argument" "unknown argument \`aud\`" \
	issuer "$ISS" aud valkey map a=b
badload "load fails with a missing ca_file" "ca_file /nonexistent" \
	issuer "$ISS" audience valkey map a=b ca_file /nonexistent

# --- the log has reasons, but never a token
logs=$(docker logs "$id-valkey" 2>&1)
leaked=0
for t in "${all_tokens[@]}"; do
	sig=${t##*.}
	[ -n "$sig" ] && [[ $logs == *"$sig"* ]] && leaked=1
	[[ $logs == *"${t%%.*}"* ]] && leaked=1
done
if [ "$leaked" = 0 ] && [[ $logs == *'rejected AUTH as user "agentorange": wrong audience'* ]]; then
	ok "log gives reasons and contains no token"
else
	bad "log gives reasons and contains no token" "$(grep 'rejected AUTH' <<<"$logs" | head)"
fi

echo
echo "$pass passed, $fail failed"
if [ "$fail" -ne 0 ]; then
	echo "--- valkey log"; docker logs "$id-valkey" 2>&1 | tail -40
	exit 1
fi
