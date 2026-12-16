#!/usr/bin/env bash
# End-to-end test of the fork's OIDC sign-in against a throwaway Authelia container.
#
# Everything lives in a temp directory and is removed afterwards: TLS cert, OIDC key, Authelia
# config, a Fredy working directory (so its own empty db/listings.db) and both processes.
# Needs: docker, openssl, node, python3, free ports 9091 and 9998, and `*.localhost` resolving
# locally (true on macOS and systemd-resolved Linux).
#
# Usage: tools/oidc-e2e/run.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE='authelia/authelia:4.39.28'
WORK="$(mktemp -d)"
CONTAINER="fredy-oidc-e2e-$$"
FREDY_PID=''
CLIENT_SECRET="$(openssl rand -hex 24)"
USER_PASSWORD="$(openssl rand -hex 12)"

cleanup() {
  [ -n "$FREDY_PID" ] && kill "$FREDY_PID" 2>/dev/null || true
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

for port in 9091 9998; do
  if lsof -iTCP:$port -sTCP:LISTEN >/dev/null 2>&1; then echo "port $port is in use" >&2; exit 1; fi
done

A="$WORK/authelia"
mkdir -p "$A" "$WORK/fredy"
hash() { docker run --rm "$IMAGE" authelia crypto hash generate "$@" | sed -n 's/^Digest: //p'; }
USER_HASH="$(hash argon2 --password "$USER_PASSWORD")"
CLIENT_HASH="$(hash pbkdf2 --variant sha512 --password "$CLIENT_SECRET")"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$A/tls.key" -out "$A/tls.crt" -days 1 \
  -subj '/CN=auth.fredy.localhost' -addext 'subjectAltName=DNS:auth.fredy.localhost' 2>/dev/null
openssl genrsa -out "$A/oidc.key" 2048 2>/dev/null

users() {
  cat > "$A/users.yml" <<EOF
users:
  linus: {displayname: 'Linus', password: '$USER_HASH', email: 'linus@fredy.localhost', groups: [$1]}
  guest: {displayname: 'Guest', password: '$USER_HASH', email: 'guest@fredy.localhost', groups: ['family']}
EOF
}
users "'fredy-admins'"
cat > "$A/configuration.yml" <<EOF
server: {address: 'tcp://:9091', tls: {key: '/config/tls.key', certificate: '/config/tls.crt'}}
log: {level: 'warn'}
identity_validation: {reset_password: {jwt_secret: '$(openssl rand -hex 32)'}}
authentication_backend: {file: {path: '/config/users.yml'}}
access_control: {default_policy: 'one_factor'}
session:
  secret: '$(openssl rand -hex 32)'
  cookies: [{domain: 'fredy.localhost', authelia_url: 'https://auth.fredy.localhost:9091'}]
storage: {encryption_key: '$(openssl rand -hex 32)', local: {path: '/config/db.sqlite3'}}
notifier: {filesystem: {filename: '/config/notification.txt'}}
identity_providers:
  oidc:
    hmac_secret: '$(openssl rand -hex 32)'
    jwks:
      - key_id: 'e2e'
        algorithm: 'RS256'
        use: 'sig'
        key: |
$(sed 's/^/          /' "$A/oidc.key")
    clients:
      # The production client (doc/oidc.md) except: http localhost redirect, implicit consent so
      # the scripted run needs no click, one_factor so no TOTP.
      - client_id: 'fredy'
        client_name: 'Fredy'
        client_secret: '$CLIENT_HASH'
        public: false
        authorization_policy: 'one_factor'
        consent_mode: 'implicit'
        require_pkce: true
        pkce_challenge_method: 'S256'
        redirect_uris: ['http://localhost:9998/api/login/oidc/callback']
        scopes: ['openid', 'profile', 'email', 'groups']
        response_types: ['code']
        grant_types: ['authorization_code']
        access_token_signed_response_alg: 'none'
        userinfo_signed_response_alg: 'none'
        token_endpoint_auth_method: 'client_secret_basic'
EOF

wait_for() { for _ in $(seq 1 40); do curl -sk -o /dev/null "$1" && return 0; sleep 1; done; echo "timeout: $1" >&2; return 1; }

docker run -d --name "$CONTAINER" -p 9091:9091 -v "$A:/config" "$IMAGE" >/dev/null
wait_for https://auth.fredy.localhost:9091/.well-known/openid-configuration

start_fredy() {
  # The secret travels as a file, as a systemd credential or podman secret would hand it over.
  printf '%s\n' "$1" >"$WORK/client-secret"
  [ -n "$FREDY_PID" ] && kill "$FREDY_PID" && wait "$FREDY_PID" 2>/dev/null || true
  (cd "$WORK/fredy" && exec env NODE_ENV=production NODE_EXTRA_CA_CERTS="$A/tls.crt" \
    FREDY_OIDC_ISSUER=https://auth.fredy.localhost:9091 FREDY_OIDC_CLIENT_ID=fredy \
    FREDY_OIDC_CLIENT_SECRET_FILE="$WORK/client-secret" FREDY_OIDC_REDIRECT_URI=http://localhost:9998/api/login/oidc/callback \
    FREDY_OIDC_ADMIN_GROUP=fredy-admins FREDY_OIDC_DISABLE_PASSWORD_LOGIN="$2" \
    node "$REPO/index.js" >>"$WORK/fredy.log" 2>&1) &
  FREDY_PID=$!
  wait_for http://localhost:9998/api/login/oidc/config
}

export NODE_EXTRA_CA_CERTS="$A/tls.crt"
signed_in() { node "$REPO/tools/oidc-e2e/drive.mjs" "$@" | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin).get("signedInAs")))'; }
FAILED=0
check() { # name, actual, expected
  if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: got $2, want $3"; FAILED=1; fi
}
admin_of() { python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("username"), d.get("isAdmin"))' "$1"; }
login_status() { curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -d "$1" http://localhost:9998/api/login; }

start_fredy "$CLIENT_SECRET" false
check 'admin-group member is created as admin' "$(admin_of "$(signed_in linus "$USER_PASSWORD")")" 'linus True'
check 'other user is created as non-admin' "$(admin_of "$(signed_in guest "$USER_PASSWORD")")" 'guest False'
out="$(node "$REPO/tools/oidc-e2e/drive.mjs" guest "$USER_PASSWORD" --logout)"
check 'logout clears the Fredy session' "$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["afterLogout"])' "$out")" '{}'
check 'local password login still works' "$(login_status '{"username":"admin","password":"admin"}')" 200
check 'OIDC-created user has no empty password' "$(login_status '{"username":"linus","password":""}')" 401

users "'family'"
docker restart "$CONTAINER" >/dev/null && wait_for https://auth.fredy.localhost:9091/.well-known/openid-configuration
check 'removal from admin group demotes on next sign-in' "$(admin_of "$(signed_in linus "$USER_PASSWORD")")" 'linus False'

start_fredy wrong-secret true
check 'password login refused when disabled' "$(login_status '{"username":"admin","password":"admin"}')" 403
check 'wrong client secret is refused' "$(signed_in guest "$USER_PASSWORD")" '{}'
check 'no secret in the log' "$(grep -c -e "$CLIENT_SECRET" -e "$USER_PASSWORD" "$WORK/fredy.log" || true)" 0

exit $FAILED
